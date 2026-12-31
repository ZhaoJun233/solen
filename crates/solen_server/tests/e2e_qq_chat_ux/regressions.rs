use super::fixtures::{
    FixedClock, HookedConversationRepo, MultiBubbleChannel, QueueLlm, open_real_storage,
    qq_group_msg, seed_member, text_blocks,
};
use super::{send_text_turn, submit_ambient};
use solen_core::channel::{ChannelKind, ConversationKey};
use solen_core::config::EngineSettings;
use solen_core::content::ContentBlock;
use solen_core::policy::PrincipalRole;
use solen_core::ports::{
    BotControlPort as _, ChannelOutboundPort, ConversationRepo, MonotonicClock, StoredMessage,
};
use solen_engine::{
    DeterministicInterjectionDecider, EnginePorts, EngineRuntime, IngressGuard, IngressGuardConfig,
    MentionKind, PacingDecision, ReplyPacingDefaults, TurnOutcome,
};
use solen_storage::SolenStorage;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tempfile::TempDir;

const SCOPE: &str = "group:10021";
const SILENT: TurnOutcome = TurnOutcome::Suppressed(PacingDecision::SuppressedPacing);
#[derive(Default)]
struct Clock(AtomicU64);
impl MonotonicClock for Clock {
    fn now_monotonic(&self) -> Duration {
        Duration::from_secs(self.0.load(Ordering::Acquire))
    }
}

async fn runtime(
    storage: &Arc<SolenStorage>,
    hooked: Arc<HookedConversationRepo>,
    clock: Arc<Clock>,
    scope: &str,
    replies: &[&str],
    settings: EngineSettings,
) -> EngineRuntime {
    timed_runtime(storage, hooked, clock, scope, replies, settings, None).await
}

async fn timed_runtime(
    storage: &Arc<SolenStorage>,
    hooked: Arc<HookedConversationRepo>,
    clock: Arc<Clock>,
    scope: &str,
    replies: &[&str],
    settings: EngineSettings,
    receipt_at: Option<u64>,
) -> EngineRuntime {
    seed_member(storage, scope, "u1", PrincipalRole::Member, &[]).await;
    let mut channel = MultiBubbleChannel::new(
        (1..=8)
            .map(|i| vec![format!("bot-{i}"), format!("alias-{i}")])
            .collect(),
    );
    if let Some(seconds) = receipt_at {
        let timer = clock.clone();
        channel.before_receipt = Some(Box::new(move || {
            timer.0.fetch_max(seconds, Ordering::AcqRel);
        }));
    }
    let channel: Arc<dyn ChannelOutboundPort> = Arc::new(channel);
    let pacing = ReplyPacingDefaults::from_engine_settings(&settings);
    EngineRuntime::with_ports_decider_and_clock(
        settings,
        pacing,
        Arc::new(IngressGuard::new(
            IngressGuardConfig {
                rate_limit_burst: 100,
                ..Default::default()
            },
            storage.clone(),
            storage.clone(),
        )),
        Arc::new(EnginePorts {
            conversations: hooked,
            memory: storage.clone(),
            llm: Arc::new(QueueLlm::from_texts(replies)),
            channels: [
                (ChannelKind::QqPrivate, channel.clone()),
                (ChannelKind::Local, channel.clone()),
                (ChannelKind::Feishu, channel),
            ]
            .into(),
            tools: None,
            time_source: Arc::new(FixedClock(1_700_000_000)),
        }),
        Arc::new(DeterministicInterjectionDecider),
        clock,
    )
}
fn settings() -> EngineSettings {
    EngineSettings {
        group_debounce_ms: 0,
        group_followup_window_secs: 90,
        group_interjection_enabled: true,
        group_interjection_probability: 20,
        ..Default::default()
    }
}
async fn direct(engine: &EngineRuntime) {
    assert!(matches!(
        send_text_turn(
            engine,
            SCOPE,
            "start",
            "start",
            MentionKind::Addressed,
            "hi"
        )
        .await,
        TurnOutcome::Replied { .. }
    ));
}
#[tokio::test]
async fn confirmed_followup_commit_failure_consumes_one_slot_and_keeps_dedup() {
    let dir = TempDir::new().unwrap();
    let db = open_real_storage(dir.path()).await;
    let engine = runtime(
        &db,
        Arc::new(HookedConversationRepo::new(db.clone())),
        Arc::default(),
        SCOPE,
        &["open", "collision", "last", "unexpected"],
        settings(),
    )
    .await;
    direct(&engine).await;
    let key = ConversationKey::parse(SCOPE).unwrap();
    // The second confirmed receipt shares its primary ID with the user row in this transaction.
    let collide = || {
        engine.handle_message(
            qq_group_msg(
                SCOPE,
                "collision",
                "bot-2",
                "u1",
                MentionKind::Ambient,
                text_blocks("next"),
            ),
            None,
            None,
        )
    };
    assert!(collide().await.is_err());
    assert!(!db.has_platform_message(&key, "bot-2").await.unwrap());
    assert_eq!(collide().await.unwrap(), TurnOutcome::Duplicate);
    assert!(
        matches!(send_text_turn(&engine,SCOPE,"last","last",MentionKind::Ambient,"next").await,TurnOutcome::Replied{reply_text,..} if reply_text=="last")
    );
    assert_eq!(
        send_text_turn(
            &engine,
            SCOPE,
            "third",
            "third",
            MentionKind::Ambient,
            "next"
        )
        .await,
        SILENT
    );
    assert_eq!(db.recent_messages(&key, 10).await.unwrap().len(), 4);
    engine.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn confirmed_interjection_keeps_cooldown_on_commit_error_and_blank_fallback() {
    for (channel, scope) in [
        (ChannelKind::QqPrivate, SCOPE),
        (ChannelKind::Feishu, "feishu:group:room"),
    ] {
        for answer in ["ordinary", ""] {
            let dir = TempDir::new().unwrap();
            let db = open_real_storage(dir.path()).await;
            let engine = runtime(
                &db,
                Arc::new(HookedConversationRepo::new(db.clone())),
                Arc::default(),
                scope,
                &[answer; 4],
                settings(),
            )
            .await;
            let turn = |id: &str| {
                let mut msg = qq_group_msg(
                    scope,
                    id,
                    id,
                    "u1",
                    MentionKind::Ambient,
                    text_blocks("ambient"),
                );
                msg.channel = channel;
                engine.handle_message(msg, None, None)
            };
            for id in ["a", "b"] {
                assert_eq!(turn(id).await.unwrap(), SILENT);
            }
            let first = turn("bot-1").await;
            if answer.is_empty() {
                assert!(matches!(first, Ok(TurnOutcome::RepliedSafeError { .. })));
            } else {
                assert!(first.is_err());
            }
            assert_eq!(turn("bot-1").await.unwrap(), TurnOutcome::Duplicate);
            for id in ["next", "again", "last"] {
                assert_eq!(turn(id).await.unwrap(), SILENT);
            }
            assert!(
                db.recent_messages(&ConversationKey::parse(scope).unwrap(), 10)
                    .await
                    .unwrap()
                    .is_empty()
            );
            engine.shutdown(Duration::from_secs(2)).await;
        }
    }
}

#[tokio::test]
async fn latency_cooldown_starts_at_receipt_not_admission() {
    for (channel, scope) in [
        (ChannelKind::QqPrivate, SCOPE),
        (ChannelKind::Feishu, "feishu:group:room"),
    ] {
        for (answer, first_id) in [("ok", "normal"), ("ok", "bot-1"), ("", "blank")] {
            let dir = TempDir::new().unwrap();
            let db = open_real_storage(dir.path()).await;
            let clock = Arc::new(Clock::default());
            let engine = timed_runtime(
                &db,
                Arc::new(HookedConversationRepo::new(db.clone())),
                clock.clone(),
                scope,
                &[answer; 4],
                EngineSettings {
                    group_interjection_cooldown_secs: 45,
                    ..settings()
                },
                Some(45),
            )
            .await;
            let turn = |id: &str| {
                let mut msg = qq_group_msg(
                    scope,
                    id,
                    id,
                    "u1",
                    MentionKind::Ambient,
                    text_blocks("next"),
                );
                msg.channel = channel;
                engine.handle_message(msg, None, None)
            };
            for id in ["a", "b"] {
                assert_eq!(turn(id).await.unwrap(), SILENT);
            }
            let first = turn(first_id).await;
            match first_id {
                "bot-1" => assert!(first.is_err()),
                "blank" => assert!(matches!(first, Ok(TurnOutcome::RepliedSafeError { .. }))),
                _ => assert!(matches!(first, Ok(TurnOutcome::Replied { .. }))),
            }
            assert_eq!(clock.0.load(Ordering::Acquire), 45);
            assert_eq!(turn(first_id).await.unwrap(), TurnOutcome::Duplicate);
            clock.0.store(89, Ordering::Release);
            for i in 4..=11 {
                assert_eq!(
                    turn(&format!("early-{i}")).await.unwrap(),
                    SILENT,
                    "{channel:?}/{first_id}"
                );
            }
            clock.0.store(90, Ordering::Release);
            // A rate-limited QQ notice consumed roll 11, unlike a denied regular reservation.
            if channel == ChannelKind::QqPrivate && answer.is_empty() {
                for i in 12..14 {
                    assert_eq!(turn(&format!("miss-{i}")).await.unwrap(), SILENT);
                }
            }
            let due = turn("due").await.unwrap();
            if answer.is_empty() {
                assert!(matches!(due, TurnOutcome::RepliedSafeError { .. }));
            } else {
                assert!(matches!(due, TurnOutcome::Replied { .. }));
            }
            engine.shutdown(Duration::from_secs(2)).await;
        }
    }
}

#[tokio::test]
async fn idle_reclaim_keeps_followup_budget_and_original_expiry() {
    for used in [1, 2] {
        let dir = TempDir::new().unwrap();
        let db = open_real_storage(dir.path()).await;
        let clock = Arc::new(Clock::default());
        let engine = runtime(
            &db,
            Arc::new(HookedConversationRepo::new(db.clone())),
            clock.clone(),
            SCOPE,
            &["open", "first", "second", "expired"],
            EngineSettings {
                actor_idle_evict_secs: 10,
                ..settings()
            },
        )
        .await;
        let turn = |id| send_text_turn(&engine, SCOPE, id, id, MentionKind::Ambient, "next");
        // Preserve the two misses too: the first post-window roll must still hit.
        for id in ["a", "b"] {
            assert_eq!(turn(id).await, SILENT);
        }
        direct(&engine).await;
        assert!(matches!(turn("first").await, TurnOutcome::Replied { .. }));
        if used == 2 {
            assert!(matches!(turn("second").await, TurnOutcome::Replied { .. }));
        }
        clock.0.store(15, Ordering::Release);
        assert_eq!(engine.reap_idle_actors().await, 0);
        assert_eq!(engine.active_actor_count(), 1);
        if used == 1 {
            assert!(
                matches!(turn("last").await, TurnOutcome::Replied { reply_text, .. } if reply_text == "second")
            );
        }
        clock.0.store(89, Ordering::Release);
        for id in ["x", "y", "z"] {
            assert_eq!(turn(id).await, SILENT);
        }
        clock.0.store(90, Ordering::Release);
        assert!(
            matches!(turn("due").await, TurnOutcome::Replied { reply_text, .. } if reply_text == "expired")
        );
        clock.0.store(100, Ordering::Release);
        assert_eq!(engine.reap_idle_actors().await, 1);
        engine.shutdown(Duration::from_secs(2)).await;
    }
}

#[tokio::test]
async fn blank_followups_throttle_only_notices_and_recover_at_cooldown() {
    let dir = TempDir::new().unwrap();
    let db = open_real_storage(dir.path()).await;
    let clock = Arc::new(Clock::default());
    let engine = runtime(
        &db,
        Arc::new(HookedConversationRepo::new(db.clone())),
        clock.clone(),
        SCOPE,
        &["hi", "", "", "", "", "first", "second"],
        settings(),
    )
    .await;
    direct(&engine).await;
    let turn = |id| send_text_turn(&engine, SCOPE, id, id, MentionKind::Ambient, "next");
    assert!(matches!(
        turn("blank").await,
        TurnOutcome::RepliedSafeError { .. }
    ));
    assert_eq!(turn("again").await, SILENT);
    clock.0.store(29, Ordering::Release);
    assert_eq!(turn("early").await, SILENT);
    clock.0.store(30, Ordering::Release);
    assert!(matches!(
        turn("due").await,
        TurnOutcome::RepliedSafeError { .. }
    ));
    for id in ["first", "second"] {
        assert!(
            matches!(turn(id).await, TurnOutcome::Replied { reply_text, .. } if reply_text == id)
        );
    }
    assert_eq!(turn("third").await, SILENT);
    let key = ConversationKey::parse(SCOPE).unwrap();
    assert_eq!(db.recent_messages(&key, 20).await.unwrap().len(), 6);
    engine.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn qq_blank_notice_does_not_replay_the_hit_or_block_the_next_normal_hit() {
    let dir = TempDir::new().unwrap();
    let db = open_real_storage(dir.path()).await;
    let engine = runtime(
        &db,
        Arc::new(HookedConversationRepo::new(db.clone())),
        Arc::default(),
        SCOPE,
        &["", "recovered"],
        settings(),
    )
    .await;
    // The deterministic decider hits on observations 3 and 11.
    for n in 1..=11 {
        let id = format!("ambient-{n}");
        let result = send_text_turn(&engine, SCOPE, &id, &id, MentionKind::Ambient, "next").await;
        match n {
            3 => assert!(matches!(result, TurnOutcome::RepliedSafeError { .. })),
            11 => assert!(
                matches!(result, TurnOutcome::Replied { reply_text, .. } if reply_text == "recovered")
            ),
            _ => assert_eq!(result, SILENT),
        }
    }
    engine.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn yielded_followups_exhaust_quota() {
    let dir = TempDir::new().unwrap();
    let db = open_real_storage(dir.path()).await;
    let engine = runtime(
        &db,
        Arc::new(HookedConversationRepo::new(db.clone())),
        Arc::default(),
        SCOPE,
        &["hi", "[NO_REPLY]", "[NO_REPLY]", "after"],
        settings(),
    )
    .await;
    direct(&engine).await;
    for id in ["one", "two", "three"] {
        assert_eq!(
            send_text_turn(&engine, SCOPE, id, id, MentionKind::Ambient, "next").await,
            SILENT,
            "{id}"
        );
    }
    let next = send_text_turn(
        &engine,
        SCOPE,
        "after",
        "after",
        MentionKind::Addressed,
        "next",
    )
    .await;
    assert!(matches!(next, TurnOutcome::Replied { reply_text, .. } if reply_text == "after"));
    engine.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn failed_followup_keeps_both_slots() {
    let dir = TempDir::new().unwrap();
    let db = open_real_storage(dir.path()).await;
    let engine = runtime(
        &db,
        Arc::new(HookedConversationRepo::new(db.clone())),
        Arc::default(),
        SCOPE,
        &["hi", "", "first", "second"],
        settings(),
    )
    .await;
    direct(&engine).await;
    assert!(matches!(
        send_text_turn(
            &engine,
            SCOPE,
            "failed",
            "failed",
            MentionKind::Ambient,
            "next"
        )
        .await,
        TurnOutcome::RepliedSafeError { .. }
    ));
    for id in ["first", "second"] {
        assert!(
            matches!(send_text_turn(&engine,SCOPE,id,id,MentionKind::Ambient,"next").await,TurnOutcome::Replied{reply_text,..} if reply_text==id)
        );
    }
    assert_eq!(
        send_text_turn(
            &engine,
            SCOPE,
            "third",
            "third",
            MentionKind::Ambient,
            "next"
        )
        .await,
        SILENT
    );
    engine.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn yielded_interjection_keeps_cooldown() {
    let dir = TempDir::new().unwrap();
    let db = open_real_storage(dir.path()).await;
    let clock = Arc::new(Clock::default());
    let engine = runtime(
        &db,
        Arc::new(HookedConversationRepo::new(db.clone())),
        clock.clone(),
        SCOPE,
        &["[NO_REPLY]", "after"],
        settings(),
    )
    .await;
    for id in ["one", "two", "three", "four"] {
        assert_eq!(
            send_text_turn(&engine, SCOPE, id, id, MentionKind::Ambient, "next").await,
            SILENT,
            "{id}"
        );
    }
    // Rolls 4..=10 miss and roll 11 hits; a denied reservation must not advance roll 11.
    for id in ["five", "six", "seven", "eight", "nine", "ten", "eleven"] {
        assert_eq!(
            send_text_turn(&engine, SCOPE, id, id, MentionKind::Ambient, "next").await,
            SILENT
        );
    }
    clock.0.store(30, Ordering::Release);
    let next = send_text_turn(
        &engine,
        SCOPE,
        "twelve",
        "twelve",
        MentionKind::Ambient,
        "next",
    )
    .await;
    assert!(matches!(next,TurnOutcome::Replied{reply_text,..} if reply_text=="after"));
    engine.shutdown(Duration::from_secs(2)).await;
}
#[tokio::test]
async fn elapsed_or_clear_during_policy_check_invalidates_followup() {
    for clear in [false, true] {
        let dir = TempDir::new().unwrap();
        let db = open_real_storage(dir.path()).await;
        let clock = Arc::new(Clock::default());
        let hooked = Arc::new(HookedConversationRepo::new(db.clone()));
        let engine = Arc::new(
            runtime(
                &db,
                hooked.clone(),
                clock.clone(),
                SCOPE,
                &["hi", "unexpected"],
                settings(),
            )
            .await,
        );
        direct(&engine).await;
        let control = engine.clone();
        hooked.arm_on_conv_rev(
            4,
            Arc::new(move || {
                let control = control.clone();
                let clock = clock.clone();
                Box::pin(async move {
                    if clear {
                        control
                            .clear_conversation_context(&ConversationKey::parse(SCOPE).unwrap())
                            .await
                            .unwrap();
                    } else {
                        clock.0.store(90, Ordering::Release);
                    }
                })
            }),
        );
        assert_eq!(
            send_text_turn(&engine, SCOPE, "next", "next", MentionKind::Ambient, "next").await,
            SILENT
        );
        engine.shutdown(Duration::from_secs(2)).await;
    }
}

#[tokio::test]
async fn expiry_at_entry_or_before_dispatch_has_the_same_roll_history_and_cooldown() {
    let key = ConversationKey::parse(SCOPE).unwrap();
    // Native buckets 37, 74, 11: two misses make the expired turn a guaranteed hit.
    for (enabled, warmup) in [(false, 0), (true, 0), (true, 2)] {
        for hook in [0, 4, 8] {
            let dir = TempDir::new().unwrap();
            let db = open_real_storage(dir.path()).await;
            let clock = Arc::new(Clock::default());
            let hooked = Arc::new(HookedConversationRepo::new(db.clone()));
            let engine = runtime(
                &db,
                hooked.clone(),
                clock.clone(),
                SCOPE,
                &["start", "hit", "unexpected"],
                EngineSettings {
                    record_suppressed_group_messages: true,
                    group_interjection_enabled: enabled,
                    ..settings()
                },
            )
            .await;
            let ambient = |id| send_text_turn(&engine, SCOPE, id, id, MentionKind::Ambient, "text");
            for id in ["first", "second"].into_iter().take(warmup) {
                assert_eq!(ambient(id).await, SILENT);
            }
            direct(&engine).await;
            clock
                .0
                .store(if hook == 0 { 90 } else { 89 }, Ordering::Release);
            if hook != 0 {
                let timer = clock.clone();
                hooked.arm_on_conv_rev(
                    hook,
                    Arc::new(move || {
                        let timer = timer.clone();
                        Box::pin(async move {
                            assert_eq!(timer.0.swap(90, Ordering::AcqRel), 89);
                        })
                    }),
                );
            }
            let late = ambient("late").await;
            assert_eq!(clock.0.load(Ordering::Acquire), 90);
            if warmup == 2 {
                assert!(
                    matches!(late,TurnOutcome::Replied { reply_text,.. } if reply_text == "hit")
                );
            } else {
                assert_eq!(late, SILENT);
            }
            assert_eq!(ambient("next").await, SILENT);
            let rows = db.recent_messages(&key, 20).await.unwrap();
            for id in ["late", "next"] {
                assert_eq!(
                    rows.iter()
                        .filter(|row| row.platform_msg_id.as_deref() == Some(id))
                        .count(),
                    1,
                    "{enabled}/{warmup}/{hook}/{id}"
                );
            }
            assert_eq!(
                rows.iter().filter(|row| row.is_self).count(),
                if warmup == 2 { 2 } else { 1 }
            );
            engine.shutdown(Duration::from_secs(2)).await;
            (*db).clone().checkpoint_and_close().await.unwrap();
        }
    }
}

async fn literal(channel: ChannelKind, scope: &str) {
    let dir = TempDir::new().unwrap();
    let db = open_real_storage(dir.path()).await;
    let engine = runtime(
        &db,
        Arc::new(HookedConversationRepo::new(db.clone())),
        Arc::default(),
        scope,
        &["[NO_REPLY]"],
        settings(),
    )
    .await;
    for id in ["one", "two", "three"] {
        let mut msg = qq_group_msg(
            scope,
            id,
            id,
            "u1",
            MentionKind::Ambient,
            text_blocks("ambient"),
        );
        msg.channel = channel;
        let outcome = engine.handle_message(msg, None, None).await.unwrap();
        if id == "three" {
            assert!(
                matches!(outcome,TurnOutcome::Replied{reply_text,..} if reply_text=="[NO_REPLY]")
            );
        } else {
            assert_eq!(outcome, SILENT);
        }
    }
    engine.shutdown(Duration::from_secs(2)).await;
}
#[tokio::test]
async fn old_feishu_interjection() {
    literal(ChannelKind::Feishu, "feishu:group:room").await;
}
#[tokio::test]
async fn local_literal_not_yielded() {
    literal(ChannelKind::Local, "local:room").await;
}
#[tokio::test]
async fn final_snapshot_read_and_suppressed_write_errors_propagate() {
    for commit in [false, true] {
        let dir = TempDir::new().unwrap();
        let db = open_real_storage(dir.path()).await;
        let hooked = Arc::new(HookedConversationRepo::new(db.clone()));
        let engine = runtime(
            &db,
            hooked.clone(),
            Arc::default(),
            SCOPE,
            &[],
            EngineSettings {
                record_suppressed_group_messages: true,
                ..settings()
            },
        )
        .await;
        let close = Arc::new(move || -> solen_core::ports::BoxFuture<'static, ()> {
            let db = (*db).clone();
            Box::pin(async move {
                db.checkpoint_and_close().await.unwrap();
            })
        });
        if commit {
            hooked.arm_before_suppressed(close);
        } else {
            hooked.arm_on_conv_rev(4, close);
        }
        let rx = submit_ambient(
            &engine,
            SCOPE,
            "one",
            "one",
            "u1",
            text_blocks("test"),
            None,
        )
        .await;
        assert!(rx.await.unwrap().is_err());
        engine.shutdown(Duration::from_secs(2)).await;
    }
}

#[tokio::test]
async fn quote_before_ambient_anchors_batch_unless_secondary_shadowed_by_user_primary() {
    for conflict in [false, true] {
        let dir = TempDir::new().unwrap();
        let db = open_real_storage(dir.path()).await;
        let hooked = Arc::new(HookedConversationRepo::new(db.clone()));
        let channel = Arc::new(MultiBubbleChannel::new(vec![
            vec!["primary".into(), "alias-1".into()],
            vec!["reply".into()],
        ]));
        seed_member(&db, SCOPE, "u1", PrincipalRole::Member, &[]).await;
        let engine = super::fixtures::build_engine(
            &db,
            hooked.clone(),
            Arc::new(QueueLlm::from_texts(&["hi", "quoted"])),
            channel.clone(),
            None,
            EngineSettings {
                group_debounce_ms: 100,
                group_debounce_max_messages: 2,
                ..EngineSettings::default()
            },
        );
        direct(&engine).await;
        if conflict {
            let storage = db.clone();
            hooked.arm_on_conv_rev(
                4,
                Arc::new(move || {
                    let storage = storage.clone();
                    Box::pin(async move {
                        storage
                            .append_message(&StoredMessage {
                                id: 0,
                                conversation_key: ConversationKey::parse(SCOPE).unwrap(),
                                platform_msg_id: Some("alias-1".into()),
                                sender_id: "u1".into(),
                                sender_name: "u1".into(),
                                role: "user".into(),
                                content: "collision".into(),
                                is_self: false,
                                created_unix: 10,
                            })
                            .await
                            .unwrap();
                    })
                }),
            );
        }
        let quote = submit_ambient(
            &engine,
            SCOPE,
            "q",
            "q",
            "u1",
            vec![
                ContentBlock::QuoteRef {
                    quoted_message_id: "alias-1".into(),
                    preview: None,
                },
                ContentBlock::Text {
                    text: "quote".into(),
                },
            ],
            None,
        )
        .await;
        let tail = submit_ambient(
            &engine,
            SCOPE,
            "tail",
            "tail",
            "u1",
            text_blocks("ambient"),
            None,
        )
        .await;
        let result = quote.await.unwrap().unwrap();
        assert_eq!(tail.await.unwrap().unwrap(), result);
        if conflict {
            assert_eq!(result, SILENT);
        } else {
            assert!(matches!(result,TurnOutcome::Replied{reply_text,..} if reply_text=="quoted"));
            assert_eq!(
                channel
                    .sent
                    .lock()
                    .unwrap()
                    .last()
                    .unwrap()
                    .reply_to_message_id
                    .as_deref(),
                Some("q")
            );
        }
        engine.shutdown(Duration::from_secs(2)).await;
    }
}

#[tokio::test]
async fn removing_quote_sender_leaves_ambient_unaddressed() {
    let dir = TempDir::new().unwrap();
    let db = open_real_storage(dir.path()).await;
    let hooked = Arc::new(HookedConversationRepo::new(db.clone()));
    let engine = runtime(
        &db,
        hooked.clone(),
        Arc::default(),
        SCOPE,
        &["hi", "unexpected"],
        EngineSettings {
            group_debounce_ms: 100,
            group_debounce_max_messages: 2,
            ..EngineSettings::default()
        },
    )
    .await;
    direct(&engine).await;
    seed_member(&db, SCOPE, "u2", PrincipalRole::Member, &[]).await;
    hooked.arm_on_conv_rev(
        1,
        Arc::new(move || {
            let db = db.clone();
            Box::pin(async move {
                seed_member(&db, SCOPE, "u2", PrincipalRole::Blocked, &[]).await;
            })
        }),
    );
    let quote = submit_ambient(
        &engine,
        SCOPE,
        "q",
        "q",
        "u2",
        vec![
            ContentBlock::QuoteRef {
                quoted_message_id: "alias-1".into(),
                preview: None,
            },
            ContentBlock::Text {
                text: "quote".into(),
            },
        ],
        None,
    )
    .await;
    let tail = submit_ambient(
        &engine,
        SCOPE,
        "tail",
        "tail",
        "u1",
        text_blocks("ambient"),
        None,
    )
    .await;
    assert!(quote.await.unwrap().is_err());
    assert_eq!(tail.await.unwrap().unwrap(), SILENT);
    engine.shutdown(Duration::from_secs(2)).await;
}

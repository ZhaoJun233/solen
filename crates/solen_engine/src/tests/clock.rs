use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use aster_forge_utils::time::TimeSource;
use solen_core::channel::ChannelKind;
use solen_core::config::EngineSettings;
use solen_core::policy::ChatVisibility;
use solen_core::ports::{
    ChannelOutboundPort, ConversationRepo, DedupRepo, LlmProviderPort, MonotonicClock,
};

use super::{InMemoryRepos, InspectingLlm, VirtualClock, local_msg};
use crate::{
    EnginePorts, EngineRuntime, IngressGuard, IngressGuardConfig, InterjectionDecider, MentionKind,
    PacingDecision, ReplyPacingDefaults, TurnOutcome,
};

#[derive(Default)]
pub(super) struct ManualClock(AtomicU64);

impl ManualClock {
    pub(super) fn advance(&self, seconds: u64) {
        self.0
            .fetch_add(seconds.saturating_mul(1_000), Ordering::Relaxed);
    }
}

impl MonotonicClock for ManualClock {
    fn now_monotonic(&self) -> Duration {
        Duration::from_millis(self.0.load(Ordering::Relaxed))
    }
}

pub(super) fn limited_guard(
    repos: &Arc<InMemoryRepos>,
    dedup: Arc<dyn DedupRepo>,
    monotonic: Arc<ManualClock>,
) -> Arc<IngressGuard> {
    Arc::new(IngressGuard::with_clock(
        IngressGuardConfig {
            rate_limit_burst: 1,
            rate_limit_refill_per_sec: 1,
            ..IngressGuardConfig::default()
        },
        repos.clone(),
        dedup,
        monotonic,
    ))
}

pub(super) struct AlwaysInterject;
impl InterjectionDecider for AlwaysInterject {
    fn roll_percentile(&self, _turns: u64) -> u8 {
        0
    }
}

pub(super) fn build_with_clocks(
    settings: EngineSettings,
    repos: &Arc<InMemoryRepos>,
    llm: Arc<dyn LlmProviderPort>,
    time_source: Arc<dyn TimeSource>,
    decider: Arc<dyn InterjectionDecider>,
    monotonic: Arc<dyn MonotonicClock>,
) -> EngineRuntime {
    let guard = Arc::new(IngressGuard::with_clock(
        IngressGuardConfig {
            max_inflight_turns: settings.max_inflight_turns,
            rate_limit_burst: 64,
            ..IngressGuardConfig::default()
        },
        repos.clone(),
        repos.clone(),
        monotonic.clone(),
    ));
    let mut channels: BTreeMap<ChannelKind, Arc<dyn ChannelOutboundPort>> = BTreeMap::new();
    channels.insert(ChannelKind::Local, repos.clone());
    let ports = Arc::new(EnginePorts {
        conversations: repos.clone(),
        memory: repos.clone(),
        llm,
        channels,
        tools: None,
        time_source,
    });
    let pacing = ReplyPacingDefaults::from_engine_settings(&settings);
    EngineRuntime::with_ports_decider_and_clock(settings, pacing, guard, ports, decider, monotonic)
}

#[tokio::test]
async fn summary_clear_resets_cooldown_with_or_without_actor_eviction() {
    use solen_core::ports::BotControlPort as _;
    for reap in [false, true] {
        for clear in [false, true] {
            let monotonic = Arc::new(ManualClock::default());
            let repos = Arc::new(InMemoryRepos::default());
            let engine = build_with_clocks(
                EngineSettings {
                    group_interjection_enabled: true,
                    group_interjection_cooldown_secs: 30,
                    group_debounce_ms: 0,
                    actor_idle_evict_secs: 10,
                    ..EngineSettings::default()
                },
                &repos,
                Arc::new(InspectingLlm::default()),
                Arc::new(VirtualClock::new(1000)),
                Arc::new(AlwaysInterject),
                monotonic.clone(),
            );
            let msg = |id| {
                local_msg(
                    "local:clear",
                    id,
                    "hello",
                    ChatVisibility::Group,
                    MentionKind::Ambient,
                )
            };
            let next = msg("second");
            assert!(matches!(
                engine.handle_message(msg("first"), None, None).await,
                Ok(TurnOutcome::Replied { .. })
            ));
            monotonic.advance(11);
            if reap {
                assert_eq!(engine.reap_idle_actors().await, 1);
            }
            if clear {
                engine
                    .clear_conversation_context(&next.conversation_key)
                    .await
                    .expect("clear");
            }
            assert_eq!(engine.active_actor_count(), usize::from(!reap));
            assert_eq!(repos.messages.lock().expect("messages").len(), 2);
            let outcome = engine.handle_message(next, None, None).await.expect("turn");
            if clear {
                assert!(matches!(outcome, TurnOutcome::Replied { .. }));
            } else {
                assert_eq!(
                    outcome,
                    TurnOutcome::Suppressed(PacingDecision::SuppressedPacing)
                );
            }
            engine.shutdown(Duration::from_secs(1)).await;
        }
    }
}

#[tokio::test]
async fn wall_clock_jumps_do_not_change_idle_or_interjection_deadlines() {
    let wall = Arc::new(VirtualClock::new(1_700_000_000));
    let monotonic = Arc::new(ManualClock::default());
    let repos = Arc::new(InMemoryRepos::default());
    let engine = build_with_clocks(
        EngineSettings {
            group_interjection_enabled: true,
            group_debounce_ms: 0,
            actor_idle_evict_secs: 10,
            ..EngineSettings::default()
        },
        &repos,
        Arc::new(InspectingLlm::default()),
        wall.clone(),
        Arc::new(AlwaysInterject),
        monotonic.clone(),
    );
    let msg = |id: &str| {
        local_msg(
            "local:clock",
            id,
            "hello",
            ChatVisibility::Group,
            MentionKind::Ambient,
        )
    };
    let submit = |id: &str| engine.handle_message(msg(id), None, None);
    let suppressed = TurnOutcome::Suppressed(PacingDecision::SuppressedPacing);
    monotonic.0.store(750, Ordering::Relaxed);
    assert!(matches!(
        submit("first").await,
        Ok(TurnOutcome::Replied { .. })
    ));
    wall.advance(31_536_000);
    assert_eq!(engine.reap_idle_actors().await, 0);
    assert_eq!(submit("forward").await.expect("local cooldown"), suppressed);
    wall.advance(-63_072_000);
    monotonic.0.store(10_749, Ordering::Relaxed);
    assert_eq!(engine.reap_idle_actors().await, 0);
    monotonic.0.store(10_750, Ordering::Relaxed);
    assert_eq!(engine.reap_idle_actors().await, 1);
    wall.advance(63_072_000);
    monotonic.0.store(30_749, Ordering::Relaxed);
    assert_eq!(
        submit("restart").await.expect("shared cooldown"),
        suppressed
    );
    wall.advance(-63_072_000);
    monotonic.0.store(30_750, Ordering::Relaxed);
    assert!(matches!(
        submit("expired").await,
        Ok(TurnOutcome::Replied { .. })
    ));
    let row = repos
        .get(&msg("read").conversation_key)
        .await
        .expect("get")
        .expect("row");
    assert_eq!(row.last_active_unix, 1_668_464_000);
    assert_eq!(
        repos
            .messages
            .lock()
            .expect("messages")
            .last()
            .expect("reply")
            .created_unix,
        row.last_active_unix
    );
    engine.shutdown(Duration::from_secs(1)).await;
}

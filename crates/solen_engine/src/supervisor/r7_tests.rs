use super::*;
use crate::tests::{InMemoryRepos, MockToolRegistry, VirtualClock, local_msg, scoped_tool_msg};
use crate::{IngressGuardConfig, MentionKind};
use aster_forge_logging::test_support::CapturedLogs;
use solen_core::error::ChatFailure;
use solen_core::ports::{
    AccessRule, AccessRuleRepo, ConversationRecord, ConversationSummary, GenerationFinish,
    LlmGeneration, LlmRequest, LlmResponse, LlmToolCall, MuteState, OutboundDeliveryReceipt,
    OutboundMessage, StoredMessage, TokenUsage, TurnBudgetTracker, TurnWrite,
};
use std::sync::atomic::AtomicUsize;

fn supervisor(
    settings: EngineSettings,
    repos: &Arc<InMemoryRepos>,
    conversations: Arc<dyn ConversationRepo>,
    llm: Arc<dyn LlmProviderPort>,
    channel: Arc<dyn ChannelOutboundPort>,
    tools: Option<Arc<dyn ToolRegistryPort>>,
) -> ConversationSupervisor {
    let guard = Arc::new(IngressGuard::new(
        IngressGuardConfig::default(),
        repos.clone(),
        repos.clone(),
    ));
    let pacing = ReplyPacingDefaults::from_engine_settings(&settings);
    ConversationSupervisor::new(
        settings,
        pacing,
        guard,
        Arc::new(EnginePorts {
            conversations,
            memory: repos.clone(),
            llm,
            channels: BTreeMap::from([(ChannelKind::Local, channel)]),
            tools,
            time_source: Arc::new(VirtualClock::new(101)),
        }),
    )
    .with_per_turn_max_tokens(Some(2000))
}

fn response(text: &str) -> LlmResponse {
    LlmResponse {
        provider_id: "synthetic".into(),
        model: "mock".into(),
        text: text.into(),
        usage: TokenUsage {
            input_tokens: 2,
            output_tokens: 1,
        },
        tool_calls: vec![],
    }
}

struct Convergence {
    finish: Result<GenerationFinish, ChatFailure>,
    text: &'static str,
    trackers: Mutex<Vec<Arc<TurnBudgetTracker>>>,
}

impl LlmProviderPort for Convergence {
    fn provider_id(&self) -> &'static str {
        "synthetic"
    }
    fn complete<'a>(
        &'a self,
        request: &'a LlmRequest,
    ) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
        Box::pin(async move {
            self.complete_generation(request, None, None)
                .await?
                .into_complete()
        })
    }
    fn complete_generation<'a>(
        &'a self,
        request: &'a LlmRequest,
        _: Option<&'a dyn LlmStreamSink>,
        _: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<LlmGeneration, SolenError>> {
        Box::pin(async move {
            let tracker = request.turn_budget.clone().expect("turn tracker");
            let mut trackers = self.trackers.lock().expect("trackers");
            assert_eq!(
                request.messages.iter().filter(|m| m.role == "tool").count(),
                trackers.len()
            );
            tracker.try_reserve(10).expect("reserve");
            trackers.push(tracker.clone());
            let final_call = request.tools.is_empty();
            let finish = if final_call {
                self.finish.map_err(SolenError::Chat)?
            } else {
                GenerationFinish::ToolCalls
            };
            tracker.reconcile(10, 3);
            let mut answer = response(if final_call { self.text } else { "" });
            if matches!(
                finish,
                GenerationFinish::ToolCalls | GenerationFinish::InvalidToolArguments
            ) {
                answer.tool_calls.push(LlmToolCall {
                    call_id: format!("call-{}", trackers.len()),
                    tool_name: "read_secret".into(),
                    arguments: if finish == GenerationFinish::InvalidToolArguments {
                        serde_json::Value::Null
                    } else {
                        serde_json::json!({"value":"private-argument"})
                    },
                });
            }
            Ok(LlmGeneration {
                finish,
                response: answer,
            })
        })
    }
}

#[tokio::test]
async fn convergence_preserves_settlement_and_never_replays_tools() {
    use GenerationFinish as Finish;
    for rounds in [1, 6] {
        for (finish, text, reason) in [
            (Ok(Finish::Stop), "answer", None),
            (
                Ok(Finish::Stop),
                " \n",
                Some(ChatFailure::ToolRoundsExhausted),
            ),
            (
                Ok(Finish::ToolCalls),
                "",
                Some(ChatFailure::ToolRoundsExhausted),
            ),
            (
                Ok(Finish::ToolCalls),
                "private-transition",
                Some(ChatFailure::ToolRoundsExhausted),
            ),
            (
                Err(ChatFailure::TransportInterrupted),
                "",
                Some(ChatFailure::TransportInterrupted),
            ),
            (
                Ok(Finish::Incomplete),
                "partial",
                Some(ChatFailure::Incomplete),
            ),
            (
                Ok(Finish::MaxTokens),
                "partial",
                Some(ChatFailure::MaxTokens),
            ),
            (
                Ok(Finish::ContentFilter),
                "partial",
                Some(ChatFailure::ContentFilter),
            ),
            (
                Ok(Finish::Unknown),
                "partial",
                Some(ChatFailure::UnknownFinish),
            ),
            (
                Ok(Finish::InvalidToolArguments),
                "partial",
                Some(ChatFailure::InvalidToolArguments),
            ),
            (
                Err(ChatFailure::InvalidStreamEncoding),
                "",
                Some(ChatFailure::InvalidStreamEncoding),
            ),
        ] {
            verify_convergence(rounds, finish, text, reason).await;
        }
    }
}

async fn verify_convergence(
    rounds: u8,
    finish: Result<GenerationFinish, ChatFailure>,
    text: &'static str,
    reason: Option<ChatFailure>,
) {
    let repos = Arc::new(InMemoryRepos::default());
    let msg = scoped_tool_msg(
        ChannelKind::Local,
        "group:10001",
        "private-event",
        "private-sender",
    );
    repos
        .upsert_rule(&AccessRule {
            scope_key: msg.conversation_key.as_str().into(),
            principal_id: msg.sender_id.clone(),
            role: PrincipalRole::Member,
            direct_allowlisted: false,
            allowed_tools: vec!["read_secret".into()],
            updated_unix: 1,
        })
        .await
        .expect("rule");
    let tools = Arc::new(MockToolRegistry::default());
    let llm = Arc::new(Convergence {
        finish,
        text,
        trackers: Mutex::default(),
    });
    let sup = supervisor(
        EngineSettings {
            max_tool_rounds: rounds,
            group_debounce_ms: 0,
            ..Default::default()
        },
        &repos,
        repos.clone(),
        llm.clone(),
        repos.clone(),
        Some(tools.clone()),
    );
    let key = msg.conversation_key.clone();
    let logs = CapturedLogs::new();
    let outcome = logs
        .capture_future(sup.handle_message(msg, None, None))
        .await
        .expect("outcome");
    let history = repos.recent_messages(&key, 10).await.expect("history");
    if let Some(expected) = reason {
        let TurnOutcome::RepliedSafeError {
            reason,
            safe_message,
            trace_id,
        } = outcome
        else {
            panic!("expected safe error: {finish:?}")
        };
        assert_eq!(reason, Some(expected));
        if let Some(message) = expected.safe_user_message() {
            assert_eq!(safe_message, format!("{message} [trace: {trace_id}]"));
        }
        assert!(history.is_empty());
        assert_eq!(logs.events().len(), 1);
    } else {
        assert!(matches!(outcome,TurnOutcome::Replied { reply_text,.. } if reply_text == "answer"));
        assert_eq!(history.len(), 2);
        assert!(logs.events().is_empty());
    }
    assert!(!logs.text().contains("private-"));
    sup.shutdown(Duration::from_secs(1)).await;
    assert_eq!(
        tools.invoked_tools.lock().expect("tools").len(),
        usize::from(rounds)
    );
    let trackers = llm.trackers.lock().expect("trackers");
    assert_eq!(trackers.len(), usize::from(rounds) + 1);
    let first = trackers.first().expect("tracker");
    assert!(trackers.iter().all(|t| Arc::ptr_eq(t, first)));
    assert_eq!(
        first.spent_tokens(),
        u64::from(rounds)
            .saturating_mul(3)
            .saturating_add(if finish.is_ok() { 3 } else { 10 })
    );
}

#[tokio::test]
async fn no_registry_rejects_pending_tools_before_convergence() {
    let repos = Arc::new(InMemoryRepos::default());
    let llm = Arc::new(Convergence {
        finish: Ok(GenerationFinish::ToolCalls),
        text: "private-transition",
        trackers: Mutex::default(),
    });
    let sup = supervisor(
        EngineSettings {
            max_tool_rounds: 1,
            ..Default::default()
        },
        &repos,
        repos.clone(),
        llm.clone(),
        repos.clone(),
        None,
    );
    let msg = inbound("no-tools");
    let key = msg.conversation_key.clone();
    assert!(matches!(
        sup.handle_message(msg, None, None).await,
        Ok(TurnOutcome::RepliedSafeError {
            reason: Some(ChatFailure::Incomplete),
            ..
        })
    ));
    assert_eq!(llm.trackers.lock().expect("trackers").len(), 1);
    assert!(
        repos
            .recent_messages(&key, 10)
            .await
            .expect("history")
            .is_empty()
    );
    sup.shutdown(Duration::from_secs(1)).await;
}

fn inbound(id: &str) -> InboundMessage {
    local_msg(
        "local:private-key",
        id,
        "private-body",
        ChatVisibility::Direct,
        MentionKind::Addressed,
    )
}

struct FaultRepo {
    inner: Arc<InMemoryRepos>,
    prepare: bool,
}
fn failure() -> SolenError {
    SolenError::Permanent {
        component: "fixture",
        detail: "private-sqlite-error".into(),
    }
}
impl ConversationRepo for FaultRepo {
    fn get<'a>(
        &'a self,
        key: &'a ConversationKey,
    ) -> BoxFuture<'a, Result<Option<ConversationRecord>, SolenError>> {
        if self.prepare {
            Box::pin(async { Err(failure()) })
        } else {
            self.inner.get(key)
        }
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
    fn commit_turn<'a>(&'a self, _: TurnWrite<'a>) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async { Err(failure()) })
    }
    fn has_platform_message<'a>(
        &'a self,
        key: &'a ConversationKey,
        id: &'a str,
    ) -> BoxFuture<'a, Result<bool, SolenError>> {
        self.inner.has_platform_message(key, id)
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
        id: i64,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<StoredMessage>, SolenError>> {
        self.inner.messages_after(key, id, limit)
    }
}

struct Receipt {
    status: Option<DeliveryStatus>,
    ids: usize,
    attempts: AtomicUsize,
}
impl ChannelOutboundPort for Receipt {
    fn channel_kind(&self) -> ChannelKind {
        ChannelKind::Local
    }
    fn send<'a>(
        &'a self,
        _: &'a OutboundMessage,
    ) -> BoxFuture<'a, Result<Option<String>, SolenError>> {
        Box::pin(async { Err(failure()) })
    }
    fn send_with_receipt<'a>(
        &'a self,
        _: &'a OutboundMessage,
        _: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<OutboundDeliveryReceipt, SolenError>> {
        Box::pin(async move {
            self.attempts.fetch_add(1, Ordering::AcqRel);
            let status = self.status.ok_or_else(failure)?;
            let message_ids = vec!["private-outbound-id".to_owned(); self.ids];
            Ok(OutboundDeliveryReceipt {
                status,
                primary_message_id: message_ids.first().cloned(),
                message_ids,
                delivered_text: if status == DeliveryStatus::Uncertain {
                    String::new()
                } else {
                    "private-prefix".into()
                },
            })
        })
    }
}

#[derive(Default)]
struct Model {
    pause: Option<usize>,
    reached: tokio::sync::Notify,
    resume: tokio::sync::Notify,
    requests: Mutex<Vec<LlmRequest>>,
}
impl Model {
    fn count(&self) -> usize {
        self.requests.lock().expect("requests").len()
    }
}
impl LlmProviderPort for Model {
    fn provider_id(&self) -> &'static str {
        "test"
    }
    fn has_model_alias(&self, alias: &str) -> bool {
        alias == "fast"
    }
    fn complete<'a>(
        &'a self,
        req: &'a LlmRequest,
    ) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
        Box::pin(async move {
            self.requests.lock().expect("requests").push(req.clone());
            if self.pause == Some(self.count()) {
                self.reached.notify_one();
                self.resume.notified().await;
            }
            Ok(response("private-answer"))
        })
    }
}

async fn submit_without_waiters(sup: &ConversationSupervisor, size: usize) {
    for i in 0..size {
        let mut msg = inbound(&format!("private-event-{i}"));
        if size == 3 {
            msg.visibility = ChatVisibility::Group;
        }
        drop(sup.submit(msg, None, None).await.expect("submit"));
    }
    sup.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn dropped_receivers_report_one_redacted_batch_failure_with_commit_precedence() {
    use DeliveryStatus::{Delivered, PartialDelivered, Uncertain};
    for (status, ids, commit, prepare, size, stage) in [
        (None, 0, false, false, 1, "outbound_delivery"),
        (Some(Delivered), 2, true, false, 1, "turn_commit"),
        (Some(PartialDelivered), 1, true, false, 1, "turn_commit"),
        (
            Some(PartialDelivered),
            0,
            false,
            false,
            3,
            "outbound_delivery",
        ),
        (Some(Uncertain), 0, false, false, 1, "outbound_delivery"),
        (Some(Delivered), 1, false, false, 1, ""),
        (None, 0, false, true, 1, "turn_prepare"),
    ] {
        let repos = Arc::new(InMemoryRepos::default());
        let channel = Arc::new(Receipt {
            status,
            ids,
            attempts: AtomicUsize::default(),
        });
        let conv: Arc<dyn ConversationRepo> = if commit || prepare {
            Arc::new(FaultRepo {
                inner: repos.clone(),
                prepare,
            })
        } else {
            repos.clone()
        };
        let sup = supervisor(
            EngineSettings {
                group_debounce_max_messages: 3,
                group_debounce_ms: 5000,
                ..Default::default()
            },
            &repos,
            conv,
            Arc::new(Model::default()),
            channel.clone(),
            None,
        );
        let logs = CapturedLogs::new();
        logs.capture_future(submit_without_waiters(&sup, size))
            .await;
        assert_eq!(
            channel.attempts.load(Ordering::Acquire),
            usize::from(!prepare)
        );
        assert_eq!(
            sup.shared.turn_commit_failures.load(Ordering::Acquire),
            u64::from(commit)
        );
        assert_eq!(
            sup.shared
                .ordinary_delivery_failures
                .load(Ordering::Acquire),
            u64::from(status.is_none() && !prepare)
        );
        if let Some(status) = status {
            assert_eq!(sup.ordinary_delivery_count(status), 1);
        }
        assert!(!logs.text().contains("private-"));
        let events = logs.events();
        assert_eq!(events.len(), usize::from(!stage.is_empty()), "{stage}");
        if let Some(event) = events.first() {
            assert_eq!(event.field("stage"), Some(stage));
            assert_eq!(
                event.level,
                if commit {
                    aster_forge_logging::Level::Error
                } else {
                    aster_forge_logging::Level::Warn
                }
            );
            assert_eq!(event.field("batch_size"), Some(size.to_string().as_str()));
            assert!(
                event
                    .field("trace_id")
                    .is_some_and(|t| t.starts_with("tr-"))
            );
            if commit || status.is_none() {
                assert_eq!(event.field("error_kind"), Some("permanent"));
            }
            if let Some(status) = status {
                assert_eq!(event.field("delivery_status"), Some(status.as_str()));
                assert_eq!(event.field("confirmed_ids"), Some(ids.to_string().as_str()));
                assert_eq!(
                    event.field("has_confirmed_delivery"),
                    Some(if status == Uncertain { "false" } else { "true" })
                );
            }
        }
    }
}

#[tokio::test]
async fn incomplete_safe_fallback_is_never_logged_as_an_ordinary_delivery() {
    let repo = Arc::new(InMemoryRepos::default());
    let model = Arc::new(Convergence {
        finish: Err(ChatFailure::InvalidStreamEncoding),
        text: "private-text",
        trackers: Mutex::default(),
    });
    let channel = Arc::new(Receipt {
        status: Some(DeliveryStatus::PartialDelivered),
        ids: 1,
        attempts: AtomicUsize::default(),
    });
    let sup = supervisor(
        EngineSettings::default(),
        &repo,
        repo.clone(),
        model,
        channel,
        None,
    );
    let logs = CapturedLogs::new();
    let outcome = logs
        .capture_future(sup.handle_message(inbound("private-event"), None, None))
        .await;
    let Ok(TurnOutcome::SafeErrorDeliveryIncomplete { trace_id, .. }) = outcome else {
        panic!("fallback status")
    };
    sup.shutdown(Duration::from_secs(1)).await;
    assert_eq!(sup.safe_error_delivery_failure_count(), 1);
    assert_eq!(
        sup.ordinary_delivery_count(DeliveryStatus::PartialDelivered),
        0
    );
    let events = logs.events();
    assert_eq!(events.len(), 2);
    assert!(
        events
            .iter()
            .all(|e| e.field("stage").is_none() && e.field("trace_id") == Some(trace_id.as_str()))
    );
    assert!(!logs.text().contains("private-"));
}

#[tokio::test]
async fn ordinary_failures_keep_dedup_and_original_error() {
    for commit in [false, true] {
        let repos = Arc::new(InMemoryRepos::default());
        let channel = Arc::new(Receipt {
            status: commit.then_some(DeliveryStatus::Delivered),
            ids: 1,
            attempts: AtomicUsize::default(),
        });
        let sup = supervisor(
            EngineSettings::default(),
            &repos,
            Arc::new(FaultRepo {
                inner: repos.clone(),
                prepare: false,
            }),
            Arc::new(Model::default()),
            channel.clone(),
            None,
        );
        let msg = inbound("private-event");
        assert!(
            matches!(sup.handle_message(msg.clone(),None,None).await,Err(SolenError::Permanent {detail,..}) if detail=="private-sqlite-error")
        );
        assert_eq!(
            sup.handle_message(msg, None, None).await.expect("dedup"),
            TurnOutcome::Duplicate
        );
        assert_eq!(channel.attempts.load(Ordering::Acquire), 1);
        sup.shutdown(Duration::from_secs(1)).await;
    }
}

#[tokio::test]
async fn cancellation_releases_dedup_without_logging_rejection_or_suppression() {
    let repos = Arc::new(InMemoryRepos::default());
    let sup = supervisor(
        EngineSettings {
            group_debounce_ms: 0,
            group_interjection_enabled: false,
            ..Default::default()
        },
        &repos,
        repos.clone(),
        Arc::new(Model::default()),
        repos.clone(),
        None,
    );
    let logs = CapturedLogs::new();
    logs.capture_future(async {
        let msg = inbound("cancel");
        let permit = sup
            .shared
            .semaphore
            .clone()
            .acquire_many_owned(
                u32::try_from(sup.shared.semaphore.available_permits()).expect("permits"),
            )
            .await
            .expect("permit");
        let cancel = CancellationToken::new();
        let rx = sup
            .submit(msg.clone(), None, Some(cancel.clone()))
            .await
            .expect("submit");
        cancel.cancel();
        assert_eq!(
            rx.await.expect("actor").expect("cancel"),
            TurnOutcome::Cancelled
        );
        drop(permit);
        assert!(matches!(
            sup.handle_message(msg, None, None).await,
            Ok(TurnOutcome::Replied { .. })
        ));
        let mut denied = inbound("rejected");
        denied.model_alias = Some("private-unknown".into());
        assert!(
            sup.handle_message(denied, None, None)
                .await
                .expect_err("unknown alias")
                .chat_rejection()
                .is_some()
        );
        let mut quiet = inbound("quiet");
        quiet.mentions_bot = false;
        quiet.visibility = ChatVisibility::Group;
        assert!(matches!(
            sup.handle_message(quiet, None, None).await,
            Ok(TurnOutcome::Suppressed(_))
        ));
        sup.shutdown(Duration::from_secs(1)).await;
    })
    .await;
    assert!(logs.events().is_empty());
}

async fn append(repo: &InMemoryRepos, key: &ConversationKey, text: String) -> i64 {
    repo.append_message(&StoredMessage {
        id: 0,
        conversation_key: key.clone(),
        platform_msg_id: None,
        sender_id: "test".into(),
        sender_name: "test".into(),
        role: "user".into(),
        content: text,
        is_self: false,
        created_unix: 1,
    })
    .await
    .expect("message")
}

#[tokio::test]
async fn stalled_summary_releases_permit_and_registration_without_advancing_history() {
    let repo = Arc::new(InMemoryRepos::default());
    let model = Arc::new(Model {
        pause: Some(2),
        ..Model::default()
    });
    let sup = supervisor(
        EngineSettings {
            turn_budget_secs: 1,
            summary_trigger_messages: 2,
            summary_max_concurrency: 1,
            ..Default::default()
        },
        &repo,
        repo.clone(),
        model.clone(),
        repo.clone(),
        None,
    );
    let msg = inbound("first");
    let key = msg.conversation_key.clone();
    let reply = sup.submit(msg, None, None).await.unwrap();
    assert!(matches!(
        reply.await.unwrap(),
        Ok(TurnOutcome::Replied { .. })
    ));
    tokio::time::timeout(Duration::from_secs(5), model.reached.notified())
        .await
        .unwrap();
    let permit = tokio::time::timeout(
        Duration::from_secs(5),
        sup.shared.summary_semaphore.acquire(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(repo.get_summary(&key).await.unwrap().is_none());
    assert!(
        !sup.shared
            .summary_inflight
            .lock()
            .unwrap()
            .contains_key(&key)
    );
    drop(permit);
    let reply = sup.submit(inbound("second"), None, None).await.unwrap();
    assert!(matches!(
        reply.await.unwrap(),
        Ok(TurnOutcome::Replied { .. })
    ));
    tokio::time::timeout(Duration::from_secs(5), async {
        while repo.get_summary(&key).await.unwrap().is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(model.count(), 4);
    sup.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn clear_before_registration_between_segments_and_before_commit_invalidates_stale_work() {
    for (pause, length) in [(1, 40), (3, 12000), (9, 12000), (2, 40)] {
        let repo = Arc::new(InMemoryRepos::default());
        let model = Arc::new(Model {
            pause: Some(pause),
            ..Model::default()
        });
        let sup = supervisor(
            EngineSettings {
                summary_trigger_messages: 1,
                context_token_budget: 256,
                ..Default::default()
            },
            &repo,
            repo.clone(),
            model.clone(),
            repo.clone(),
            None,
        );
        let msg = inbound("private-event");
        let key = msg.conversation_key.clone();
        let base = append(&repo, &key, "old".into()).await;
        repo.upsert_summary(&ConversationSummary {
            conversation_key: key.clone(),
            summary_text: "private-old".into(),
            covered_until_msg_id: base,
            updated_unix: 1,
        })
        .await
        .expect("summary");
        append(&repo, &key, "m".repeat(length)).await;
        let rx = sup.submit(msg, None, None).await.expect("submit");
        tokio::time::timeout(Duration::from_secs(5), model.reached.notified())
            .await
            .expect("pause reached");
        if pause == 3 {
            // Clear mid-fold before the next segment can be requested.
            sup.clear_summary(&key).await.expect("clear");
            model.resume.notify_one();
        } else {
            // Queue clear first; the model may return while the commit/checkpoint gate is held.
            let held = sup.shared.summary_gate.lock().await;
            let mut clear = std::pin::pin!(sup.clear_summary(&key));
            tokio::select! {
                biased;
                _ = &mut clear => panic!("clear bypassed gate"),
                () = std::future::ready(()) => {}
            }
            model.resume.notify_one();
            tokio::task::yield_now().await;
            drop(held);
            clear.await.expect("clear");
        }
        assert!(matches!(
            rx.await.expect("actor"),
            Ok(TurnOutcome::Replied { .. })
        ));
        sup.shutdown(Duration::from_secs(1)).await;
        assert_eq!(model.count(), pause);
        assert!(repo.get_summary(&key).await.expect("read").is_none());
        assert!(
            !sup.shared
                .summary_folds
                .lock()
                .expect("cache")
                .contains(&key)
        );
        assert_eq!(sup.shared.current_summary_epoch(&key).expect("epoch"), 1);
    }
}

fn params(key: &ConversationKey, threshold: usize) -> crate::SummaryCompactionRequest {
    crate::SummaryCompactionRequest {
        context_token_budget: 6000,
        key: key.clone(),
        fallback_covered_until_id: i64::MAX,
        trigger_threshold: threshold,
        updated_unix: 1,
    }
}

#[tokio::test]
async fn public_compaction_uses_caller_gate_cancel_and_persisted_cursor() {
    let repo = Arc::new(InMemoryRepos::default());
    let model = Arc::new(Model::default());
    let gate = tokio::sync::Mutex::new(());
    let key = inbound("short").conversation_key;
    for _ in 0..24 {
        append(&repo, &key, "short".into()).await;
    }
    let compact = |threshold| {
        crate::context::maybe_compact_summary(
            params(&key, threshold),
            repo.clone(),
            repo.clone(),
            model.clone(),
            None,
            &gate,
        )
    };
    compact(0).await;
    assert_eq!(model.count(), 0);
    let held = gate.lock().await;
    let cancel = EngineCancelAdapter {
        token: CancellationToken::new(),
    };
    let mut task = std::pin::pin!(crate::context::maybe_compact_summary(
        params(&key, 24),
        repo.clone(),
        repo.clone(),
        model.clone(),
        Some(&cancel),
        &gate
    ));
    tokio::select! {
        biased;
        () = &mut task => panic!("commit bypassed gate"),
        () = std::future::ready(()) => {}
    }
    assert_eq!(model.count(), 1);
    assert!(repo.get_summary(&key).await.expect("read").is_none());
    cancel.token.cancel();
    drop(held);
    task.await;
    assert!(repo.get_summary(&key).await.expect("read").is_none());
    for watermark in [24, 48] {
        compact(24).await;
        assert_eq!(
            repo.get_summary(&key)
                .await
                .expect("read")
                .expect("summary")
                .covered_until_msg_id,
            watermark
        );
        if watermark == 24 {
            for _ in 0..24 {
                append(&repo, &key, "short".into()).await;
            }
        }
    }
    assert_eq!(model.count(), 3);
}

#[tokio::test]
async fn public_compaction_has_no_cross_trigger_checkpoint_and_refuses_tiny_budgets() {
    let repo = Arc::new(InMemoryRepos::default());
    let model = Arc::new(Model::default());
    let key = inbound("oversized").conversation_key;
    let gate = tokio::sync::Mutex::new(());
    append(&repo, &key, "界".repeat(10000)).await;
    for (budget, calls) in [(95, 0), (256, 8), (256, 16)] {
        let mut request = params(&key, 1);
        request.context_token_budget = budget;
        crate::context::maybe_compact_summary(
            request,
            repo.clone(),
            repo.clone(),
            model.clone(),
            None,
            &gate,
        )
        .await;
        assert_eq!(model.count(), calls);
        assert!(repo.get_summary(&key).await.expect("summary").is_none());
    }
    let requests = model.requests.lock().expect("requests");
    assert_eq!(requests.first(), requests.get(8));
}

#[tokio::test]
async fn default_budget_selects_longest_prefix_and_restarts_from_durable_coverage() {
    let repo = Arc::new(InMemoryRepos::default());
    let gate = tokio::sync::Mutex::new(());
    let key = inbound("long").conversation_key;
    for _ in 0..60 {
        append(&repo, &key, "界".repeat(10000)).await;
    }
    for expected in [16, 32, 38] {
        let model = Arc::new(Model::default());
        crate::context::maybe_compact_summary(
            params(&key, 24),
            repo.clone(),
            repo.clone(),
            model.clone(),
            None,
            &gate,
        )
        .await;
        assert_eq!(
            repo.get_summary(&key)
                .await
                .expect("read")
                .expect("summary")
                .covered_until_msg_id,
            expected
        );
        assert!(model.count() <= 8);
        for request in model.requests.lock().expect("requests").iter() {
            assert_eq!(request.max_output_tokens, Some(512));
            let tokens: usize = request
                .messages
                .iter()
                .map(|m| crate::estimate_blocks_tokens(&m.blocks))
                .sum();
            assert!((5000..=6000).contains(&tokens));
        }
    }
}

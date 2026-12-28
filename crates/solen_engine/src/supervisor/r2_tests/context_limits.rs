use super::*;
use crate::MentionKind;
use crate::context::{assemble_context, estimate_blocks_tokens};
use solen_core::content::ContentBlock;
use solen_core::error::ChatRejection;
use solen_core::ports::{ConversationSummary, InboundMessage, LlmMessage, MemoryFact};

fn settings() -> EngineSettings {
    EngineSettings {
        system_prompt: "test".into(),
        context_token_budget: 256,
        summary_trigger_messages: 0,
        group_debounce_ms: 0,
        ..EngineSettings::default()
    }
}

fn input(id: &str, len: usize) -> InboundMessage {
    local_msg(
        "local:limits",
        id,
        &"a".repeat(len),
        ChatVisibility::Direct,
        MentionKind::Addressed,
    )
}

#[tokio::test]
async fn mandatory_blocks_are_measured_in_full_before_dispatch() {
    let repos = Arc::new(InMemoryRepos::default());
    let llm = budget_llm(None, 0);
    let supervisor =
        build_supervisor_with_tools(settings(), &repos, llm.clone(), repos.clone(), None, None);
    for (size, expected) in [(64, 17), (1020, 256), (1021, 257), (2048, 513)] {
        let msg = input(&size.to_string(), size);
        assert_eq!(estimate_blocks_tokens(&msg.blocks) + 1, expected);
        let result = assemble_context(&settings(), None, &msg, vec![], &*repos, &*repos).await;
        if expected <= 256 {
            assert_eq!(result.expect("fits").estimated_tokens, expected);
        } else {
            assert_eq!(
                result.expect_err("over").chat_rejection(),
                Some(ChatRejection::ContextBudgetExceeded)
            );
        }
    }
    let mut image = input("image", 1);
    image.blocks.push(ContentBlock::ImageRef {
        url: "https://example.com/image".into(),
        mime_type: None,
    });
    let mut quote = input("quote", 1016);
    quote.blocks.push(ContentBlock::QuoteRef {
        quoted_message_id: "id".into(),
        preview: Some("text".into()),
    });
    for msg in [image, quote, input("over", 1021), input("large", 2048)] {
        let err = supervisor
            .handle_message(msg, None, None)
            .await
            .expect_err("rejection");
        assert_eq!(
            err.chat_rejection(),
            Some(ChatRejection::ContextBudgetExceeded)
        );
    }
    assert_eq!(llm.calls.load(Ordering::Acquire), 0);
    assert!(matches!(
        supervisor
            .handle_message(input("exact", 1020), None, None)
            .await,
        Ok(TurnOutcome::Replied { .. })
    ));
    assert_eq!(llm.calls.load(Ordering::Acquire), 1);
    supervisor.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn unknown_turn_and_stored_alias_do_not_use_default() {
    let repos = Arc::new(InMemoryRepos::default());
    let llm = budget_llm(None, 0);
    let supervisor =
        build_supervisor_with_tools(settings(), &repos, llm.clone(), repos.clone(), None, None);
    let key = input("seed", 1).conversation_key;
    repos
        .touch(&key, ChannelKind::Local, "test".into(), 1)
        .await
        .expect("touch");
    let mut record = repos.get(&key).await.expect("read").expect("row");
    record.model_override = Some("retired".into());
    repos.upsert(&record).await.expect("store");
    for alias in [None, Some("missing"), Some("default")] {
        let mut msg = input(alias.unwrap_or("stored"), 4);
        msg.model_alias = alias.map(str::to_owned);
        let err = supervisor
            .handle_message(msg, None, None)
            .await
            .expect_err("explicit alias");
        assert_eq!(err.chat_rejection(), Some(ChatRejection::UnknownModelAlias));
    }
    assert_eq!(llm.calls.load(Ordering::Acquire), 0);
    let mut known = input("known", 4);
    known.model_alias = Some("configured".into());
    assert!(matches!(
        supervisor.handle_message(known, None, None).await,
        Ok(TurnOutcome::Replied { .. })
    ));
    assert_eq!(llm.calls.load(Ordering::Acquire), 1);
    supervisor.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn optional_sections_fit_whole_and_evict_without_separating_tool_pairs() {
    let repos = InMemoryRepos::default();
    let msg = input("optional", 4);
    repos
        .upsert_summary(&ConversationSummary {
            conversation_key: msg.conversation_key.clone(),
            summary_text: "s".repeat(2048),
            covered_until_msg_id: 42,
            updated_unix: 1,
        })
        .await
        .expect("summary");
    for content in ["a".repeat(2048), "aaaa short".into()] {
        repos
            .write_fact(&MemoryFact {
                id: 0,
                scope_key: msg.conversation_key.clone(),
                subject_id: None,
                category: "note".into(),
                content,
                updated_unix: 1,
            })
            .await
            .expect("fact");
    }
    let mut ctx = assemble_context(&settings(), None, &msg, vec![], &repos, &repos)
        .await
        .expect("optional");
    assert_eq!(ctx.summary_covered_until_id, 42);
    let system = &ctx.request.messages.first().expect("system").blocks;
    assert_eq!(
        system,
        &[ContentBlock::Text {
            text: "test\n\nRelevant scoped memory facts:\n- [note] aaaa short".into()
        }]
    );
    assert_eq!(ctx.estimated_tokens, estimate_blocks_tokens(system) + 1);
    let call = LlmToolCall {
        call_id: "call".into(),
        tool_name: "read".into(),
        arguments: serde_json::json!({}),
    };
    ctx.request
        .messages
        .push(LlmMessage::assistant_tool_calls("text".into(), vec![call]));
    ctx.request.messages.push(LlmMessage::tool_result(
        "call".into(),
        "read".into(),
        "r".repeat(980),
    ));
    ctx.fit_request(256).expect("evict optional facts");
    assert_eq!(ctx.request.messages.len(), 4);
    assert_eq!(
        ctx.request.messages.first().expect("system").blocks,
        vec![ContentBlock::Text {
            text: "test".into()
        }]
    );
    assert_eq!(ctx.estimated_tokens, 253);
    ctx.request.messages.push(LlmMessage::new(
        "system",
        vec![ContentBlock::Text {
            text: "final instruction".into(),
        }],
    ));
    assert_eq!(
        ctx.fit_request(256).expect_err("over").chat_rejection(),
        Some(ChatRejection::ContextBudgetExceeded)
    );
}

#[tokio::test]
async fn merged_group_input_is_checked_as_sent() {
    let repos = Arc::new(InMemoryRepos::default());
    let llm = budget_llm(None, 0);
    let supervisor = build_supervisor_with_tools(
        EngineSettings {
            group_debounce_ms: 500,
            group_debounce_max_messages: 2,
            ..settings()
        },
        &repos,
        llm.clone(),
        repos.clone(),
        None,
        None,
    );
    let mut responses = vec![];
    for id in ["one", "two"] {
        let mut msg = input(id, 510);
        msg.visibility = ChatVisibility::Group;
        responses.push(supervisor.submit(msg, None, None).await.expect("submit"));
    }
    for rx in responses {
        assert_eq!(
            rx.await
                .expect("response")
                .expect_err("merged over")
                .chat_rejection(),
            Some(ChatRejection::ContextBudgetExceeded)
        );
    }
    assert_eq!(llm.calls.load(Ordering::Acquire), 0);
    supervisor.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn remote_rejections_use_only_safe_reason_and_trace() {
    let repos = Arc::new(InMemoryRepos::default());
    seed_rule(&repos, "group:10001", "u1", vec![]).await;
    let llm = budget_llm(None, 0);
    let supervisor =
        build_supervisor_with_tools(settings(), &repos, llm.clone(), repos.clone(), None, None);
    for reason in [
        ChatRejection::UnknownModelAlias,
        ChatRejection::ContextBudgetExceeded,
    ] {
        let mut msg = scoped_tool_msg(ChannelKind::QqPrivate, "group:10001", reason.as_str(), "u1");
        if reason == ChatRejection::UnknownModelAlias {
            msg.model_alias = Some("untrusted-alias".into());
        } else {
            msg.blocks = input("oversized", 2048).blocks;
        }
        let TurnOutcome::RepliedSafeError {
            safe_message,
            trace_id,
            ..
        } = supervisor
            .handle_message(msg, None, None)
            .await
            .expect("fallback")
        else {
            panic!("expected safe reason")
        };
        assert_eq!(
            safe_message,
            format!("{} [trace: {trace_id}]", reason.safe_user_message())
        );
    }
    assert_eq!(llm.calls.load(Ordering::Acquire), 0);
    assert_eq!(
        supervisor.ordinary_delivery_count(DeliveryStatus::Delivered),
        0
    );
    supervisor.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn oversized_tool_arguments_stop_after_first_completion() {
    let repos = Arc::new(InMemoryRepos::default());
    seed_rule(&repos, "group:10004", "u4", vec!["read_secret".into()]).await;
    let mut llm = budget_llm(Some("read_secret"), 0);
    Arc::get_mut(&mut llm).expect("exclusive").arguments =
        serde_json::json!({"query":"x".repeat(2048)});
    let supervisor = build_budget_supervisor(
        settings(),
        &repos,
        &llm,
        &Arc::new(MockToolRegistry::default()),
        None,
    );
    let msg = scoped_tool_msg(ChannelKind::Local, "group:10004", "tool", "u4");
    let err = supervisor
        .handle_message(msg, None, None)
        .await
        .expect_err("arguments exceed budget");
    assert_eq!(
        err.chat_rejection(),
        Some(ChatRejection::ContextBudgetExceeded)
    );
    assert_eq!(llm.calls.load(Ordering::Acquire), 1);
    supervisor.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn schema_tool_round_and_convergence_cannot_exceed_budget() {
    for (chars, rounds, expected_calls) in [(1016, 2, 0), (948, 2, 1), (900, 1, 1)] {
        let repos = Arc::new(InMemoryRepos::default());
        seed_rule(&repos, "group:10004", "u4", vec!["read_secret".into()]).await;
        let llm = budget_llm(Some("read_secret"), 0);
        let supervisor = build_budget_supervisor(
            EngineSettings {
                max_tool_rounds: rounds,
                ..settings()
            },
            &repos,
            &llm,
            &Arc::new(MockToolRegistry::default()),
            None,
        );
        let mut msg = scoped_tool_msg(ChannelKind::Local, "group:10004", "tool", "u4");
        msg.blocks = vec![ContentBlock::Text {
            text: "x".repeat(chars),
        }];
        let err = supervisor
            .handle_message(msg, None, None)
            .await
            .expect_err("exceeds budget");
        assert_eq!(
            err.chat_rejection(),
            Some(ChatRejection::ContextBudgetExceeded)
        );
        assert_eq!(llm.calls.load(Ordering::Acquire), expected_calls);
        supervisor.shutdown(Duration::from_secs(1)).await;
    }
}

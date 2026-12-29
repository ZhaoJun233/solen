use super::{Fixture, answer, completion, history_len, key, ledger, stop, turn};
use serde_json::json;
use solen_core::{error::ChatFailure, ports::MemoryRepo};
use solen_engine::TurnOutcome;

fn call(index: usize, text: &str, invalid: Option<&str>) -> Vec<u8> {
    let args = if let Some(raw) = invalid {
        raw.to_owned()
    } else {
        json!({"content":format!("oolong sample {index}")}).to_string()
    };
    completion(
        json!({"content":text,"tool_calls":[{"index":0,"type":"function","id":format!("call-{index}"),"function":{"name":"memory_write","arguments":args}}]}),
        "tool_calls",
    )
}

#[cfg(unix)]
#[tokio::test]
async fn daemon_socket_returns_exhaustion_after_one_real_tool_execution() {
    use solen_channels::local_ipc::send_local_ipc_request;
    use solen_core::ports::{
        AccessRule, AccessRuleRepo, LocalIpcChatRequest, LocalIpcRequest, LocalIpcResponse,
        local_ipc_socket_path,
    };
    let mut fixture = Fixture::new(|index, _| call(index, "private-marker", None)).await;
    fixture.config.engine.max_tool_rounds = 1;
    let server = fixture.start().await;
    let storage = server.storage().clone();
    storage
        .upsert_rule(&AccessRule {
            scope_key: "local:fixture".into(),
            principal_id: "cli-owner".into(),
            role: solen_core::policy::PrincipalRole::Owner,
            direct_allowlisted: true,
            allowed_tools: vec!["memory_write".into()],
            updated_unix: 10000,
        })
        .await
        .expect("rule");
    let socket = local_ipc_socket_path(&fixture.config.storage.data_dir);
    let shutdown = server.shutdown_token();
    let running = tokio::spawn(server.run());
    let request = LocalIpcRequest::Chat(LocalIpcChatRequest {
        conversation_key: "local:fixture".into(),
        text: "hello".into(),
        model_alias: None,
        request_id: None,
    });
    let response = send_local_ipc_request(&socket, &request, std::time::Duration::from_secs(10))
        .await
        .expect("response");
    assert!(
        matches!(&response,LocalIpcResponse::Error(error) if error.code=="tool_rounds_exhausted" && error.detail=="chat failed"),
        "{response:?}"
    );
    assert_eq!(
        storage
            .search_facts(&key(), "oolong", 10)
            .await
            .expect("facts")
            .len(),
        1
    );
    assert_eq!(fixture.requests.lock().expect("requests").len(), 2);
    shutdown.cancel();
    running.await.expect("join").expect("shutdown");
}

#[tokio::test]
async fn final_generation_cannot_replay_tools_or_publish_transition_text() {
    use ChatFailure::{
        ContentFilter, InvalidToolArguments, MaxTokens, ToolRoundsExhausted, TransportInterrupted,
        UnknownFinish,
    };
    for rounds in [1_usize, 6] {
        for (last, expected) in [
            (answer("done"), None),
            (answer("  "), Some(ToolRoundsExhausted)),
            (call(rounds, "", None), Some(ToolRoundsExhausted)),
            (
                call(rounds, "private-marker", None),
                Some(ToolRoundsExhausted),
            ),
            (
                b"data: {\"choices\":[{\"delta\":{\"content\":\"unfinished\"}}]}\n\n".to_vec(),
                Some(TransportInterrupted),
            ),
            (completion(json!({}), "length"), Some(MaxTokens)),
            (completion(json!({}), "content_filter"), Some(ContentFilter)),
            (completion(json!({}), "other"), Some(UnknownFinish)),
            (call(rounds, "", Some("{")), Some(InvalidToolArguments)),
        ] {
            let mut fixture = Fixture::new(move |index, _| {
                if index < rounds {
                    call(index, "", None)
                } else {
                    last.clone()
                }
            })
            .await;
            fixture.config.engine.max_tool_rounds = rounds.try_into().expect("rounds");
            let server = fixture.start().await;
            let outcome = turn(&server).await;
            if let Some(failure) = expected {
                assert!(
                    matches!(&outcome, TurnOutcome::RepliedSafeError { reason: Some(code), safe_message, trace_id } if *code == failure && failure.safe_user_message().is_none_or(|expected| &format!("{expected} [trace: {trace_id}]") == safe_message)),
                    "{failure:?} {outcome:?}"
                );
                assert_eq!(history_len(&server).await, 0);
            } else {
                assert!(
                    matches!(outcome, TurnOutcome::Replied { reply_text, .. } if reply_text == "done")
                );
                assert_eq!(history_len(&server).await, 2);
            }
            assert_eq!(
                server
                    .storage()
                    .search_facts(&key(), "oolong", 10)
                    .await
                    .expect("facts")
                    .len(),
                rounds
            );
            let budget = ledger(&server).await;
            assert_eq!(
                usize::try_from(budget.settled_attempts).expect("count"),
                rounds.saturating_add(usize::from(expected != Some(TransportInterrupted)))
            );
            {
                let requests = fixture.requests.lock().expect("requests");
                assert_eq!(requests.len(), rounds.saturating_add(1));
                assert!(requests.last().expect("last").get("tools").is_none());
            }
            stop(server).await;
        }
    }
}

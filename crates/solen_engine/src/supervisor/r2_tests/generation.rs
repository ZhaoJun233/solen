use super::*;
use solen_core::ports::{GenerationFinish, LlmGeneration};

struct FailedGeneration(GenerationFinish, AtomicUsize);

impl LlmProviderPort for FailedGeneration {
    fn provider_id(&self) -> &'static str {
        "synthetic"
    }

    fn complete<'a>(&'a self, _: &'a LlmRequest) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
        panic!("engine must consume generation outcomes")
    }

    fn complete_generation<'a>(
        &'a self,
        _: &'a LlmRequest,
        _: Option<&'a dyn LlmStreamSink>,
        _: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<LlmGeneration, SolenError>> {
        Box::pin(async move {
            self.1.fetch_add(1, Ordering::AcqRel);
            let empty = self.0 == GenerationFinish::Stop;
            Ok(LlmGeneration {
                finish: self.0,
                response: LlmResponse {
                    provider_id: "synthetic".into(),
                    model: "test".into(),
                    text: if empty {
                        String::new()
                    } else {
                        "partial".into()
                    },
                    tool_calls: if self.0 == GenerationFinish::MaxTokens {
                        vec![LlmToolCall {
                            call_id: "call".into(),
                            tool_name: "read_secret".into(),
                            arguments: serde_json::json!({}),
                        }]
                    } else {
                        vec![]
                    },
                    usage: TokenUsage::default(),
                },
            })
        })
    }
}

#[tokio::test]
async fn failed_or_empty_generation_never_executes_tools_or_commits_a_reply() {
    for finish in [
        GenerationFinish::MaxTokens,
        GenerationFinish::ContentFilter,
        GenerationFinish::Incomplete,
        GenerationFinish::Unknown,
        GenerationFinish::Stop,
    ] {
        let repos = Arc::new(InMemoryRepos::default());
        seed_rule(&repos, "group:10004", "u4", vec!["read_secret".to_owned()]).await;
        let registry = Arc::new(MockToolRegistry::default());
        let llm = Arc::new(FailedGeneration(finish, AtomicUsize::new(0)));
        let supervisor = build_supervisor_with_tools(
            EngineSettings::default(),
            &repos,
            llm.clone(),
            repos.clone(),
            Some(registry.clone()),
            None,
        );
        let msg = scoped_tool_msg(ChannelKind::Local, "group:10004", "generation", "u4");
        let key = msg.conversation_key.clone();
        let outcome = supervisor.handle_message(msg, None, None).await.unwrap();
        assert!(
            matches!(outcome,TurnOutcome::RepliedSafeError {ref safe_message,..} if !safe_message.contains("partial"))
        );
        assert_eq!(llm.1.load(Ordering::Acquire), 1);
        assert!(registry.invoked_tools.lock().unwrap().is_empty());
        assert_eq!(
            supervisor.ordinary_delivery_count(DeliveryStatus::Delivered),
            0
        );
        assert!(
            !repos
                .recent_messages(&key, 10)
                .await
                .unwrap()
                .iter()
                .any(|m| m.is_self)
        );
    }
}

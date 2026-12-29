use super::{Fixture, answer, key};
use crate::support::{ManualMonotonic, VirtualClock, open_storage, probe_router};
use solen_core::ports::{ConversationRepo, MemoryRepo, StoredMessage};
use solen_engine::{
    SummaryCompactionRequest, context::maybe_compact_summary, estimate_text_tokens,
};
use std::sync::Arc;

fn conversation() -> solen_core::ports::ConversationRecord {
    solen_core::ports::ConversationRecord {
        conversation_key: key(),
        channel_kind: solen_core::channel::ChannelKind::Local,
        title_masked: "fixture".into(),
        persona_id: None,
        model_override: None,
        pacing_json: None,
        muted: false,
        last_active_unix: 1,
    }
}

#[tokio::test]
async fn durable_summary_resumes_in_order_after_storage_reopen() {
    for length in [20, 4000] {
        let fixture = Fixture::new(|_, _| answer("summary")).await;
        let router = Arc::new(probe_router(
            fixture
                .config
                .providers
                .first()
                .expect("mock")
                .base_url
                .clone(),
            10000,
            Arc::new(VirtualClock::new(10000)),
            Arc::new(ManualMonotonic::default()),
        ));
        let gate = tokio::sync::Mutex::new(());
        let mut previous = 0;
        for batch in [0, 1] {
            let db = open_storage(&fixture.config.storage.data_dir).await;
            if batch == 0 {
                db.upsert(&conversation()).await.expect("conversation");
            }
            if batch == 1 {
                assert_eq!(
                    db.get_summary(&key())
                        .await
                        .expect("read")
                        .expect("persisted")
                        .covered_until_msg_id,
                    previous
                );
            }
            let mut ids = vec![];
            for index in 0..24 {
                ids.push(
                    db.append_message(&StoredMessage {
                        id: 0,
                        conversation_key: key(),
                        platform_msg_id: None,
                        sender_id: "owner".into(),
                        sender_name: "Owner".into(),
                        role: "user".into(),
                        content: format!("marker-{batch}-{index:02} {}", "界".repeat(length)),
                        is_self: false,
                        created_unix: 10000,
                    })
                    .await
                    .expect("append"),
                );
            }
            maybe_compact_summary(
                SummaryCompactionRequest {
                    key: key(),
                    trigger_threshold: 24,
                    context_token_budget: 6000,
                    updated_unix: 10000,
                    fallback_covered_until_id: i64::MAX,
                },
                db.clone(),
                db.clone(),
                router.clone(),
                None,
                &gate,
            )
            .await;
            let saved = db
                .get_summary(&key())
                .await
                .expect("read")
                .expect("summary");
            assert!(saved.covered_until_msg_id > previous);
            if length == 20 {
                assert_eq!(saved.covered_until_msg_id, *ids.last().expect("last"));
            } else {
                assert!(saved.covered_until_msg_id < *ids.last().expect("last"));
            }
            previous = saved.covered_until_msg_id;
            drop(db);
        }
        let requests = fixture.requests.lock().expect("requests");
        let mut prompts = String::new();
        for request in requests.iter() {
            let text = request
                .pointer("/messages/0/content")
                .and_then(serde_json::Value::as_str)
                .expect("summary text");
            assert!(estimate_text_tokens(text) <= 6000);
            prompts.push_str(text);
        }
        assert!(prompts.contains("Previous summary:\nsummary"));
        for index in 0..24 {
            assert_eq!(prompts.matches(&format!("marker-0-{index:02} ")).count(), 1);
        }
    }
}

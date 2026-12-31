use std::time::Duration;

use serde_json::{Value, json};
use solen_core::channel::ConversationKey;
use solen_core::content::ContentBlock;
use solen_core::ports::{ChannelOutboundPort as _, DeliveryStatus, OutboundMessage};

use super::super::ONEBOT_BUBBLE_DELAY_MS;
use super::{Fixture, Reply, SplitMode, Wire, message};

#[tokio::test(start_paused = true)]
async fn group_quoted_reply_splits_natural_paragraphs_with_logical_separator_on_http_and_ws() {
    let text = "First paragraph\n\nSecond paragraph\n\nThird paragraph";
    let expected_chunks = vec![
        "First paragraph".to_owned(),
        "Second paragraph".to_owned(),
        "Third paragraph".to_owned(),
    ];
    for wire in [Wire::Http, Wire::Ws] {
        for (second_reply, expected_ids) in [
            (Reply::Ok, vec!["1", "second", "3"]),
            (Reply::NoId, vec!["1", "3"]),
        ] {
            let f = Fixture::new_with_split(
                wire,
                &[Reply::Ok, second_reply, Reply::Ok],
                SplitMode::Natural,
            )
            .await;
            let receipt = f.send(text).await.expect("receipt");
            assert_eq!(receipt.status, DeliveryStatus::Delivered);
            assert_eq!(receipt.delivered_text, text);
            assert_eq!(receipt.primary_message_id.as_deref(), Some("1"));
            assert_eq!(receipt.message_ids, expected_ids);
            f.assert_wire(&expected_chunks, 3);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn paragraph_failure_and_uncertain_never_append_unconfirmed_separator() {
    let text = "Para one\n\nPara two\n\nPara three";
    for wire in [Wire::Http, Wire::Ws] {
        let f_fail =
            Fixture::new_with_split(wire, &[Reply::Ok, Reply::Failed], SplitMode::Natural).await;
        let partial = f_fail.send(text).await.expect("partial");
        assert_eq!(partial.status, DeliveryStatus::PartialDelivered);
        assert_eq!(partial.delivered_text, "Para one");
        assert_eq!(partial.message_ids, vec!["1"]);
        f_fail.assert_wire(&["Para one".to_owned(), "Para two".to_owned()], 1);

        let f_uncertain =
            Fixture::new_with_split(wire, &[Reply::Ok, Reply::Async], SplitMode::Natural).await;
        let uncertain = f_uncertain.send(text).await.expect("uncertain");
        assert_eq!(uncertain.status, DeliveryStatus::Uncertain);
        assert_eq!(uncertain.delivered_text, "Para one");
        assert_eq!(uncertain.message_ids, vec!["1"]);
        f_uncertain.assert_wire(&["Para one".to_owned(), "Para two".to_owned()], 1);
    }
}

#[tokio::test(start_paused = true)]
async fn cancellation_during_inter_bubble_delay_returns_partial_delivered_without_resending() {
    let text = "Alpha\n\nBeta\n\nGamma";
    for wire in [Wire::Http, Wire::Ws] {
        let f = Fixture::new_with_split(wire, &[Reply::Ok], SplitMode::Natural).await;
        let token = f.script.cancel.0.clone();
        let cancel_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(ONEBOT_BUBBLE_DELAY_MS / 2)).await;
            token.cancel();
        });
        let receipt = f.send(text).await.expect("partial");
        cancel_task.await.expect("cancel task");
        assert_eq!(receipt.status, DeliveryStatus::PartialDelivered);
        assert_eq!(receipt.delivered_text, "Alpha");
        assert_eq!(receipt.message_ids, vec!["1"]);
        f.assert_wire(&["Alpha".to_owned()], 1);
    }
}

#[tokio::test(start_paused = true)]
async fn private_chat_unquoted_reminder_and_disabled_flag_never_split_paragraphs() {
    let text = "Part A\n\nPart B";
    for wire in [Wire::Http, Wire::Ws] {
        // 1) split_paragraphs = false on group quoted reply: single chunk.
        let f_off = Fixture::new_with_split(wire, &[Reply::Ok], SplitMode::Disabled).await;
        let receipt_off = f_off.send(text).await.expect("off");
        assert_eq!(receipt_off.status, DeliveryStatus::Delivered);
        assert_eq!(receipt_off.delivered_text, text);
        f_off.assert_wire(&[text.to_owned()], 1);

        // 2) Unquoted group reminder (reply_to_message_id = None): single chunk even when enabled.
        let f_unquoted = Fixture::new_with_split(wire, &[Reply::Ok], SplitMode::Natural).await;
        let unquoted_msg = OutboundMessage {
            conversation_key: ConversationKey::parse("group:10001").expect("key"),
            reply_to_message_id: None,
            blocks: vec![ContentBlock::Text {
                text: text.to_owned(),
            }],
        };
        let receipt_unquoted = f_unquoted
            .channel
            .send_with_receipt(&unquoted_msg, Some(&f_unquoted.script.cancel))
            .await
            .expect("unquoted");
        f_unquoted.assert_drained();
        assert_eq!(receipt_unquoted.status, DeliveryStatus::Delivered);
        assert_eq!(receipt_unquoted.delivered_text, text);
        assert_eq!(
            f_unquoted.script.requests.lock().expect("requests").len(),
            1
        );

        // 3) Private chat (dm:10001) with reply_to_message_id = Some: single chunk.
        let f_dm = Fixture::new_with_split(wire, &[Reply::Ok], SplitMode::Natural).await;
        let dm_msg = OutboundMessage {
            conversation_key: ConversationKey::parse("dm:10001").expect("key"),
            reply_to_message_id: Some("quoted".to_owned()),
            blocks: vec![ContentBlock::Text {
                text: text.to_owned(),
            }],
        };
        let receipt_dm = f_dm
            .channel
            .send_with_receipt(&dm_msg, Some(&f_dm.script.cancel))
            .await
            .expect("dm");
        f_dm.assert_drained();
        assert_eq!(receipt_dm.status, DeliveryStatus::Delivered);
        assert_eq!(receipt_dm.delivered_text, text);
        let requests = f_dm.script.requests.lock().expect("requests");
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests.first().and_then(|p| p.get("user_id")),
            Some(&json!(10001))
        );
        let segments = requests
            .first()
            .and_then(|p| p.get("message"))
            .and_then(Value::as_array)
            .expect("segments");
        assert_eq!(segments.len(), 2);
        assert_eq!(
            segments.last(),
            Some(&json!({"type":"text","data":{"text":text}}))
        );
    }
}

#[tokio::test]
async fn hard_split_overflow_falls_back_without_inter_bubble_delay() {
    let text = format!("{}\n\n{}", "a".repeat(220), "b".repeat(220));
    let expected = crate::chunking::split_markdown_safe(&text, 100);
    assert!(expected.len() > 4);
    let replies = vec![Reply::Ok; expected.len()];
    let f = Fixture::new_with_split(Wire::Ws, &replies, SplitMode::Natural).await;
    let start = tokio::time::Instant::now();
    let receipt = f
        .channel
        .send_with_receipt(&message(&text), Some(&f.script.cancel))
        .await
        .expect("hard split fallback");
    f.assert_drained();
    assert_eq!(receipt.status, DeliveryStatus::Delivered);
    assert_eq!(receipt.message_ids.len(), expected.len());
    assert_eq!(receipt.delivered_text, expected.concat());
    // Fallback path sets is_new_paragraph = false on every chunk, so zero 650ms waits occur.
    assert!(start.elapsed() < Duration::from_millis(ONEBOT_BUBBLE_DELAY_MS));
}

use super::{NoopSender, StreamOutcome, TestClock, build_channel, check_stream, heartbeat};
use crate::onebot::protocol::{OneBotFrame, parse_onebot_frame};
use StreamOutcome::{Message, NonMessage, Renewed, Timeout};
use serde_json::{Value, json};
use solen_core::ports::{ReadinessProbe as _, ReverseWsIngressPort as _};
use std::sync::Arc;

fn cases() -> Vec<(Value, StreamOutcome)> {
    let mut out = Vec::new();
    let anonymous = json!({"id":10005,"name":"sample","flag":"flag"});
    for subtype in [Some("normal"), Some("notice"), Some("anonymous"), None] {
        for data in [Some(anonymous.clone()), Some(Value::Null), None] {
            let mut frame = json!({"post_type":"message","message_type":"group","time":100,"self_id":10001,"user_id":10002,"group_id":10003,"message_id":1,"message":"test"});
            let obj = frame.as_object_mut().expect("group");
            if let Some(kind) = subtype {
                obj.insert("sub_type".into(), json!(kind));
            }
            let is_object = data.as_ref().is_some_and(Value::is_object);
            if let Some(value) = data {
                obj.insert("anonymous".into(), value);
            }
            let valid = subtype.is_none() || (subtype == Some("anonymous")) == is_object;
            out.push((frame, if valid { Message } else { Timeout }));
        }
    }
    for (mut frame, expected) in [
        (
            json!({"post_type":"message","message_type":"private","message_id":1,"message":"test","anonymous":anonymous}),
            Timeout,
        ),
        (
            json!({"post_type":"message","message_type":"private","message_id":1,"message":"test","group_id":10003}),
            Timeout,
        ),
        (
            json!({"post_type":"message","message_type":"private","sub_type":"group","message_id":-1,"raw_message":"test"}),
            Message,
        ),
        (
            json!({"post_type":"request","request_type":"friend","group_id":10003,"flag":"flag"}),
            Timeout,
        ),
        (
            json!({"post_type":"request","request_type":"friend","flag":"flag"}),
            NonMessage,
        ),
        (
            json!({"post_type":"request","request_type":"group","group_id":10003,"sub_type":"invite","flag":"flag"}),
            NonMessage,
        ),
        (
            json!({"post_type":"notice","notice_type":"notify","sub_type":"poke","target_id":10001}),
            NonMessage,
        ),
        (
            json!({"post_type":"notice","notice_type":"notify","sub_type":"poke","target_id":10001,"honor_type":"emotion"}),
            Timeout,
        ),
    ] {
        let obj = frame.as_object_mut().expect("event");
        obj.insert("self_id".into(), json!(10001));
        obj.insert("user_id".into(), json!(10002));
        out.push((frame, expected));
    }
    let lifecycle = json!({"post_type":"meta_event","meta_event_type":"lifecycle","self_id":10001,"sub_type":"connect"});
    for (key, value) in [
        ("sub_type", json!("enable")),
        ("sub_type", json!("disable")),
        ("sub_type", json!("invalid")),
        ("status", json!({"online":true})),
        ("interval", json!(5000)),
    ] {
        let mut mixed = lifecycle.clone();
        mixed
            .as_object_mut()
            .expect("meta")
            .insert(key.into(), value);
        out.push((mixed, Timeout));
    }
    out.push((lifecycle, Renewed));
    out.push((heartbeat(&json!({"good":true})), Renewed));
    for (kind, user, operator, expected) in [
        ("leave", 10002, "10002", NonMessage),
        ("leave", 10002, "10004", Timeout),
        ("kick_me", 10001, "10004", NonMessage),
        ("kick_me", 10002, "10004", Timeout),
        ("kick", 10001, "10004", Timeout),
    ] {
        out.push((json!({"post_type":"notice","notice_type":"group_decrease","sub_type":kind,"self_id":"10001","group_id":10003,"user_id":user,"operator_id":operator}),expected));
    }
    notice_cases(&mut out);
    out
}

fn notice_cases(out: &mut Vec<(Value, StreamOutcome)>) {
    let variants = json!({"sub_type":"set","honor_type":"emotion","group_id":10003,"operator_id":10004,"target_id":10005,"duration":1,"file":{"id":"sample","name":"sample","size":1,"busid":0},"message_id":-1});
    for mut frame in [
        json!({"notice_type":"group_upload","group_id":10003,"file":{"id":"sample","name":"sample","size":1,"busid":0}}),
        json!({"notice_type":"group_admin","group_id":10003,"sub_type":"unset"}),
        json!({"notice_type":"group_decrease","group_id":10003,"operator_id":10004,"sub_type":"kick"}),
        json!({"notice_type":"group_increase","group_id":10003,"operator_id":10004,"sub_type":"approve"}),
        json!({"notice_type":"group_ban","group_id":10003,"operator_id":10004,"duration":1,"sub_type":"ban"}),
        json!({"notice_type":"friend_add"}),
        json!({"notice_type":"friend_recall","message_id":-1}),
        json!({"notice_type":"group_recall","group_id":10003,"operator_id":10004,"message_id":-1}),
        json!({"notice_type":"notify","group_id":10003,"target_id":10005,"sub_type":"poke"}),
        json!({"notice_type":"notify","group_id":10003,"target_id":10005,"sub_type":"lucky_king"}),
        json!({"notice_type":"notify","group_id":10003,"honor_type":"emotion","sub_type":"honor"}),
    ] {
        let obj = frame.as_object_mut().expect("notice");
        obj.insert("post_type".into(), json!("notice"));
        obj.insert("self_id".into(), json!(10001));
        obj.insert("user_id".into(), json!(10002));
        for (key, value) in variants.as_object().expect("fields") {
            if key == "group_id" && frame.get("sub_type").and_then(Value::as_str) == Some("poke") {
                continue;
            }
            let mut mixed = frame.clone();
            let fields = mixed.as_object_mut().expect("notice");
            if fields.remove(key).is_none() {
                fields.insert(key.clone(), value.clone());
            }
            out.push((mixed, Timeout));
        }
        out.push((frame, NonMessage));
    }
}

#[test]
fn classify_before_reverse_dispatch() {
    for (frame, expected) in cases() {
        let raw = frame.to_string();
        assert!(
            matches!(
                (&expected, parse_onebot_frame(&raw)),
                (Timeout, OneBotFrame::Malformed)
                    | (Message, OneBotFrame::Message(_))
                    | (Renewed, OneBotFrame::Meta(_))
                    | (NonMessage, OneBotFrame::NonMessage)
            ),
            "{raw}"
        );
        let clock = Arc::new(TestClock::new(100));
        let mut channel = build_channel(clock.clone());
        channel.config.heartbeat_timeout_secs = 10;
        let channel = Arc::new(channel);
        let id = channel.on_connected(Arc::new(NoopSender));
        clock.set(120);
        assert!(!channel.is_ready());
        let task = channel
            .clone()
            .prepare_text_frame(id, raw)
            .expect("consume");
        let valid = !matches!(expected, Timeout);
        let metrics = channel.metrics_snapshot();
        assert_eq!(task.is_some(), matches!(expected, Message), "{frame}");
        assert_eq!(channel.is_ready(), valid, "{frame}");
        assert_eq!(
            metrics.last_heartbeat_unix,
            if valid { 120 } else { 100 },
            "{frame}"
        );
        assert_eq!(
            metrics.heartbeats,
            u64::from(matches!(expected, Renewed)),
            "{frame}"
        );
    }
}

#[tokio::test]
async fn forward_deadline_and_backoff_per_variant() {
    futures_util::future::join_all(
        cases()
            .into_iter()
            .map(|(frame, expected)| check_stream(frame, expected)),
    )
    .await;
}

use std::sync::Arc;
use std::time::Duration;

use futures_util::SinkExt as _;
use serde_json::{Value, json};
use solen_core::config::OneBotConnectionMode;
use solen_core::ports::{ReadinessProbe as _, ReverseWsIngressPort as _};
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;

use super::{NoopSender, StreamOutcome, TestClock, build_channel, check_frames, heartbeat};
use crate::onebot::protocol::{OneBotFrame, parse_onebot_frame};

struct Case {
    raw: String,
    valid: bool,
}

fn bounds(out: &mut Vec<Case>, frame: &Value, field: &str, min: i64, max: i64) {
    let mut template = frame.clone();
    *template.pointer_mut(field).expect("numeric field") = json!("BOUND");
    let template = template.to_string();
    let is_id = field.ends_with("_id") || field == "/anonymous/id";
    let min = i128::from(min);
    let max = i128::from(max);
    // Raw substitution keeps i64::MIN - 1 exact on the wire.
    for (value, valid) in [
        (min, true),
        (min.saturating_sub(1), false),
        (max, true),
        (max.saturating_add(1), false),
    ] {
        let literal = value.to_string();
        out.push(Case {
            raw: template.replace(r#""BOUND""#, &literal),
            valid,
        });
        if is_id {
            out.push(Case {
                raw: template.replace("BOUND", &literal),
                valid,
            });
        }
    }
    if field == "/message_id" {
        for zero in ["0", r#""0""#] {
            out.push(Case {
                raw: template.replace(r#""BOUND""#, zero),
                valid: false,
            });
        }
    }
}

fn cases() -> Vec<Case> {
    let mut out = Vec::new();
    let mut beat = heartbeat(&json!({"online":true,"good":true}));
    beat.as_object_mut()
        .expect("heartbeat")
        .insert("time".into(), json!(100));
    for field in ["/interval", "/time", "/self_id"] {
        bounds(&mut out, &beat, field, 1, i64::MAX);
    }
    for kind in ["private", "group"] {
        let mut msg = json!({"post_type":"message","message_type":kind,"self_id":10001,"user_id":10002,"message_id":1,"message":"test","font":1,"sender":{"age":20}});
        if kind == "group" {
            let obj = msg.as_object_mut().expect("message");
            obj.insert("group_id".into(), json!(10003));
            obj.insert("sub_type".into(), json!("anonymous"));
            obj.insert(
                "anonymous".into(),
                json!({"id":10005,"name":"sample","flag":"flag"}),
            );
            for field in ["/group_id", "/anonymous/id"] {
                bounds(&mut out, &msg, field, 1, i64::MAX);
            }
        }
        bounds(&mut out, &msg, "/user_id", 1, i64::MAX);
        for field in ["/message_id", "/font"] {
            bounds(
                &mut out,
                &msg,
                field,
                i64::from(i32::MIN),
                i64::from(i32::MAX),
            );
        }
        bounds(&mut out, &msg, "/sender/age", 0, i64::from(i32::MAX));
        for (user, valid) in [
            ("1", true),
            ("0", false),
            ("9223372036854775807", true),
            ("9223372036854775808", false),
        ] {
            *msg.pointer_mut("/user_id").expect("user") = json!(user);
            *msg.pointer_mut("/sender").expect("sender") = json!({"user_id":user});
            out.push(Case {
                raw: msg.to_string(),
                valid,
            });
        }
    }
    let ban = json!({"post_type":"notice","notice_type":"group_ban","self_id":10001,"user_id":10002,"group_id":10003,"operator_id":10004,"sub_type":"ban","duration":1});
    bounds(&mut out, &ban, "/duration", 0, i64::MAX);
    bounds(&mut out, &ban, "/operator_id", 1, i64::MAX);
    let upload = json!({"post_type":"notice","notice_type":"group_upload","self_id":10001,"user_id":10002,"group_id":10003,"file":{"size":1,"busid":1,"id":"test","name":"sample"}});
    bounds(&mut out, &upload, "/file/size", 0, i64::MAX);
    bounds(&mut out, &upload, "/file/busid", i64::MIN, i64::MAX);
    let poke = json!({"post_type":"notice","notice_type":"notify","sub_type":"poke","self_id":10001,"user_id":10002,"group_id":10003,"target_id":10004});
    bounds(&mut out, &poke, "/target_id", 1, i64::MAX);
    for recall in [
        json!({"post_type":"notice","notice_type":"friend_recall","self_id":10001,"user_id":10002,"message_id":1}),
        json!({"post_type":"notice","notice_type":"group_recall","self_id":10001,"user_id":10002,"group_id":10003,"operator_id":10004,"message_id":1}),
    ] {
        bounds(&mut out, &recall, "/message_id", i64::MIN, i64::MAX);
    }
    let request = json!({"post_type":"request","request_type":"group","self_id":10001,"user_id":10002,"group_id":10003,"sub_type":"add","flag":"flag"});
    for field in ["/user_id", "/group_id"] {
        bounds(&mut out, &request, field, 1, i64::MAX);
    }
    out
}

#[test]
fn numeric_bounds_classify_before_reverse_dispatch() {
    for Case { raw, valid } in cases() {
        let parsed = parse_onebot_frame(&raw);
        assert_eq!(matches!(parsed, OneBotFrame::Malformed), !valid, "{raw}");
        let clock = Arc::new(TestClock::new(100));
        let mut channel = build_channel(clock.clone());
        channel.config.heartbeat_timeout_secs = 5;
        let channel = Arc::new(channel);
        let id = channel.on_connected(Arc::new(NoopSender));
        clock.set(120);
        assert!(!channel.is_ready());
        let task = channel
            .clone()
            .prepare_text_frame(id, raw.clone())
            .expect("consume");
        assert_eq!(
            task.is_some(),
            matches!(parsed, OneBotFrame::Message(_)),
            "{raw}"
        );
        let metrics = channel.metrics_snapshot();
        assert_eq!(channel.is_ready(), valid, "{raw}");
        assert_eq!(metrics.last_heartbeat_unix, if valid { 120 } else { 100 });
        assert_eq!(
            metrics.heartbeats,
            u64::from(matches!(parsed, OneBotFrame::Meta(_)))
        );
        assert_eq!(
            channel.bad_frames.lock().expect("counts").get(&id).copied(),
            (!valid).then_some(1)
        );
    }
}

#[tokio::test]
async fn invalid_numeric_bounds_cannot_renew_or_reset_backoff() {
    let invalid: Vec<_> = cases()
        .into_iter()
        .filter(|c| !c.valid)
        .map(|c| c.raw)
        .collect();
    check_frames(&invalid, StreamOutcome::Timeout).await;
}

#[tokio::test]
async fn each_valid_boundary_refreshes_forward_activity() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let clock = Arc::new(TestClock::new(100));
    let mut channel = build_channel(clock.clone());
    channel.config.mode = OneBotConnectionMode::ForwardWs;
    channel.config.ws_url = Some(format!("ws://{}", listener.local_addr().expect("address")));
    channel.config.heartbeat_timeout_secs = 5;
    let channel = Arc::new(channel);
    let cancel = CancellationToken::new();
    let worker = channel.clone().spawn_forward_ws(cancel.clone());
    tokio::time::timeout(Duration::from_secs(10), async {
        let (socket, _) = listener.accept().await.expect("connect");
        let mut peer = tokio_tungstenite::accept_async(socket)
            .await
            .expect("upgrade");
        while !channel.metrics_snapshot().connected {
            tokio::task::yield_now().await;
        }
        let mut now = 100_i64;
        for case in cases().into_iter().filter(|c| c.valid) {
            now = now.saturating_add(7);
            clock.set(now);
            assert!(!channel.is_ready());
            peer.send(Message::text(case.raw)).await.expect("send");
            while channel.metrics_snapshot().last_heartbeat_unix != now {
                tokio::task::yield_now().await;
            }
            assert!(channel.is_ready());
        }
        assert!(channel.bad_frames.lock().expect("counts").is_empty());
        assert_eq!(channel.metrics_snapshot().reconnects, 0);
        cancel.cancel();
        worker.await.expect("worker");
    })
    .await
    .expect("all valid frames accepted");
}

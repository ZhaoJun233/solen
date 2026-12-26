mod actions;
mod crossfield;
mod matrix;
mod numbers;
mod timing;

use std::sync::Arc;

use serde_json::{Value, json};
use solen_core::config::OneBotConnectionMode;
use solen_core::ports::{ReadinessProbe as _, ReverseWsIngressPort as _};

use super::{NoopSender, TestClock, build_channel};

fn heartbeat(status: &Value) -> Value {
    json!({"post_type":"meta_event","meta_event_type":"heartbeat","self_id":10001,"interval":5000,"status":status})
}

#[test]
fn reverse_ws_liveness_matrix() {
    let invalid = (false, 100, 0);
    let online = (true, 120, 1);
    let offline = (false, 120, 1);
    for (frame, expected) in [
        (json!({}), invalid),
        (json!({"post_type":""}), invalid),
        (json!({"post_type":"meta_event"}), invalid),
        (
            json!({"post_type":"meta_event","meta_event_type":false}),
            invalid,
        ),
        (heartbeat(&json!({"online":true})), online),
        (json!({"post_type":"notice"}), invalid),
        (json!({"post_type":"notice","notice_type":" "}), invalid),
        (json!({"post_type":"request"}), invalid),
        (json!({"post_type":"request","request_type":false}), invalid),
        (
            json!({"post_type":"meta_event","meta_event_type":"lifecycle","self_id":10001}),
            invalid,
        ),
        (
            json!({"post_type":"meta_event","meta_event_type":"lifecycle","self_id":10001,"sub_type":"connect"}),
            online,
        ),
        (heartbeat(&json!({"online":false})), offline),
        (heartbeat(&json!({"online":false,"good":true})), offline),
        (heartbeat(&json!({"online":"false"})), invalid),
        (heartbeat(&json!({"online":1})), invalid),
        (heartbeat(&json!({"good":true})), online),
        (heartbeat(&json!({"online":"false","good":true})), invalid),
        (heartbeat(&json!({"online":[],"good":true})), invalid),
        (heartbeat(&json!({"good":"true"})), invalid),
        (heartbeat(&json!({"online":true,"good":"bad"})), invalid),
        (heartbeat(&json!({"online":null,"good":true})), invalid),
        (heartbeat(&json!({"online":true,"good":false})), online),
        (heartbeat(&json!({"good":false})), offline),
        (heartbeat(&json!([])), invalid),
    ] {
        let clock = Arc::new(TestClock::new(100));
        let mut channel = build_channel(clock.clone());
        channel.config.heartbeat_timeout_secs = 10;
        let channel = Arc::new(channel);
        let id = channel.on_connected(Arc::new(NoopSender));
        clock.set(120);
        assert!(!channel.is_ready());
        assert!(
            channel
                .clone()
                .prepare_text_frame(id, frame.to_string())
                .expect("consume")
                .is_none()
        );
        let metrics = channel.metrics_snapshot();
        let actual = (
            channel.is_ready(),
            metrics.last_heartbeat_unix,
            metrics.heartbeats,
        );
        assert_eq!(actual, expected, "{frame}");
        if expected == invalid {
            assert_eq!(channel.bad_frames.lock().expect("lock").get(&id), Some(&1));
        }
    }
}

#[tokio::test]
async fn forward_ws_missing_meta_type() {
    check_stream(json!({"post_type":"meta_event"}), StreamOutcome::Timeout).await;
}

#[tokio::test]
async fn forward_ws_mistyped_online_with_good() {
    check_stream(
        heartbeat(&json!({"online":"false","good":true})),
        StreamOutcome::Timeout,
    )
    .await;
}

#[tokio::test]
async fn forward_ws_valid_heartbeat() {
    check_stream(heartbeat(&json!({"online":true})), StreamOutcome::Renewed).await;
}

enum StreamOutcome {
    Timeout,
    Renewed,
    Message,
    NonMessage,
}

#[test]
fn malformed_matrix_never_dispatches_or_revives_reverse_ws() {
    use crate::onebot::protocol::{OneBotFrame, parse_onebot_frame};
    for frame in matrix::malformed() {
        let raw = frame.to_string();
        assert_eq!(parse_onebot_frame(&raw), OneBotFrame::Malformed, "{raw}");
        let clock = Arc::new(TestClock::new(100));
        let mut channel = build_channel(clock.clone());
        channel.config.heartbeat_timeout_secs = 10;
        let channel = Arc::new(channel);
        let id = channel.on_connected(Arc::new(NoopSender));
        clock.set(120);
        assert!(!channel.is_ready());
        assert!(
            channel
                .clone()
                .prepare_text_frame(id, raw)
                .expect("consume")
                .is_none()
        );
        let m = channel.metrics_snapshot();
        assert_eq!(
            (
                channel.is_ready(),
                m.last_heartbeat_unix,
                m.heartbeats,
                m.messages_in
            ),
            (false, 100, 0, 0)
        );
        assert_eq!(channel.bad_frames.lock().expect("lock").get(&id), Some(&1));
    }
}

#[tokio::test]
async fn forward_ws_rejects_missing_body_and_blank_ids() {
    check_frames(&matrix::r3(), StreamOutcome::Timeout).await;
}

#[tokio::test]
async fn forward_ws_rejects_malformed_matrix() {
    check_frames(&matrix::malformed(), StreamOutcome::Timeout).await;
}

async fn check_stream(frame: Value, expected: StreamOutcome) {
    check_frames(&[&frame; 32], expected).await;
}

async fn check_frames(frames: &[impl ToString + Sync], expected: StreamOutcome) {
    let valid = !matches!(expected, StreamOutcome::Timeout);
    let clock = Arc::new(TestClock::new(100));
    let mut channel = build_channel(clock.clone());
    channel.config.mode = OneBotConnectionMode::ForwardWs;
    channel.config.heartbeat_timeout_secs = 5;
    let id = channel.on_connected(Arc::new(NoopSender));
    assert!(!frames.is_empty());
    let mut now = 100_i64;
    for frame in frames {
        now = now.saturating_add(7);
        clock.set(now);
        assert!(!channel.is_ready());
        let raw = frame.to_string();
        let (renew, event) = channel.route_inbound(id, &raw).expect("route");
        assert_eq!(renew, valid, "{raw}");
        assert_eq!(
            event.is_some(),
            matches!(expected, StreamOutcome::Message),
            "{raw}"
        );
        if let Some(event) = event {
            channel.handle_message_event(event).await.expect("dispatch");
        }
        assert_eq!(channel.is_ready(), valid, "{raw}");
        assert_eq!(
            channel.metrics_snapshot().last_heartbeat_unix,
            if valid { now } else { 100 },
            "{raw}"
        );
    }
    let count = u64::try_from(frames.len()).expect("bounded matrix");
    let metrics = channel.metrics_snapshot();
    assert_eq!(
        metrics.messages_in,
        if matches!(expected, StreamOutcome::Message) {
            count
        } else {
            0
        }
    );
    assert_eq!(
        metrics.heartbeats,
        if matches!(expected, StreamOutcome::Renewed) {
            count
        } else {
            0
        }
    );
    assert_eq!(metrics.reconnects, 0);
    assert_eq!(
        channel
            .bad_frames
            .lock()
            .expect("counts")
            .get(&id)
            .copied()
            .map(u64::from),
        (!valid).then_some(count)
    );
}

mod actions;
mod crossfield;
mod matrix;
mod numbers;

use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt as _, StreamExt as _};
use serde_json::{Value, json};
use solen_core::config::OneBotConnectionMode;
use solen_core::ports::{ReadinessProbe as _, ReverseWsIngressPort as _};
use tokio::time::{Instant, timeout};
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;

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
    let [empty, user, group] = matrix::r3();
    tokio::join!(
        check_stream(empty, StreamOutcome::Timeout),
        check_stream(user, StreamOutcome::Timeout),
        check_stream(group, StreamOutcome::Timeout)
    );
}

#[tokio::test]
async fn forward_ws_rejects_malformed_matrix() {
    check_frames(&matrix::malformed(), StreamOutcome::Timeout).await;
}

async fn check_stream(frame: Value, expected: StreamOutcome) {
    check_frames(&[frame], expected).await;
}

async fn check_frames(frames: &[impl ToString + Sync], expected: StreamOutcome) {
    let valid = !matches!(expected, StreamOutcome::Timeout);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let clock = Arc::new(TestClock::new(100));
    let mut channel = build_channel(clock.clone());
    channel.config.mode = OneBotConnectionMode::ForwardWs;
    channel.config.ws_url = Some(format!("ws://{}", listener.local_addr().expect("address")));
    channel.config.heartbeat_timeout_secs = 5;
    channel.config.reconnect_initial_ms = 500;
    channel.config.reconnect_max_ms = 5000;
    let channel = Arc::new(channel);
    let cancel = CancellationToken::new();
    let worker = channel.clone().spawn_forward_ws(cancel.clone());
    let limit = Duration::from_secs(3);
    let (stream, _) = timeout(limit, listener.accept())
        .await
        .expect("connect deadline")
        .expect("connect");
    let mut peer = tokio_tungstenite::accept_async(stream)
        .await
        .expect("upgrade");
    timeout(limit, async {
        while !channel.metrics_snapshot().connected {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("registered");
    clock.set(107);
    let start = Instant::now();
    if frames.len() > 1 {
        for frame in frames {
            peer.send(Message::text(frame.to_string()))
                .await
                .expect("send matrix");
        }
        let count = u32::try_from(frames.len()).expect("bounded matrix");
        timeout(limit, async {
            while channel.bad_frames.lock().expect("counts").values().next() != Some(&count) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("each malformed frame counted before disconnect");
        assert!(!channel.is_ready());
    }
    let frame = frames.first().expect("stream frame");
    let mut tick = tokio::time::interval(Duration::from_millis(200));
    let window = tokio::time::sleep(Duration::from_millis(6400));
    tokio::pin!(window);
    loop {
        tokio::select! {
            biased;
            () = &mut window => { assert!(valid, "bad frames renewed deadline"); break; }
            _ = peer.next() => { assert!(!valid, "valid stream closed"); break; }
            _ = tick.tick() => { peer.send(Message::text(frame.to_string())).await.expect("send"); }
        }
    }
    let elapsed = start.elapsed();
    let metrics = channel.metrics_snapshot();
    assert_eq!(metrics.connected, valid);
    assert_eq!(channel.is_ready(), valid);
    if matches!(expected, StreamOutcome::Message) {
        assert!(metrics.messages_in > 25);
    } else {
        assert_eq!(metrics.messages_in, 0);
    }
    assert_eq!(metrics.reconnects, u64::from(!valid));
    if valid {
        if matches!(expected, StreamOutcome::Renewed) {
            assert!(metrics.heartbeats > 25);
        } else {
            assert_eq!(metrics.heartbeats, 0);
        }
        assert_eq!(metrics.last_heartbeat_unix, 107);
    } else {
        assert!((Duration::from_millis(4800)..Duration::from_secs(6)).contains(&elapsed));
        assert_eq!((metrics.last_heartbeat_unix, metrics.heartbeats), (100, 0));
    }
    drop(peer);
    let disconnected = Instant::now();
    let _next = timeout(limit, listener.accept())
        .await
        .expect("reconnect deadline")
        .expect("reconnect");
    let delay = disconnected.elapsed();
    cancel.cancel();
    worker.await.expect("worker");
    let expected = super::super::compute_jittered_backoff(500, 5000, u32::from(!valid));
    assert!(
        delay.abs_diff(expected) < Duration::from_millis(350),
        "{delay:?}"
    );
}

use super::{NoopSender, TestClock, build_channel, heartbeat};
use futures_util::SinkExt as _;
use serde_json::json;
use solen_core::config::OneBotConnectionMode;
use solen_core::ports::{ReadinessProbe as _, ReverseWsIngressPort as _};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::time::advance;
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn configured_blank_reference_is_not_an_anonymous_request() {
    let mut channel = build_channel(Arc::new(TestClock::new(100)));
    assert!(
        channel
            .resolve_configured_token()
            .await
            .expect("absent")
            .is_none()
    );
    for invalid in ["", " \t", "${BAD-NAME}"] {
        channel.config.access_token_ref = Some(invalid.to_owned());
        assert!(matches!(
            channel.resolve_configured_token().await,
            Err(solen_core::error::SolenError::Permanent { detail, .. })
                if detail == "invalid onebot access_token_ref"
        ));
    }
}

#[test]
fn retired_reverse_session_cannot_change_replacement_liveness() {
    let clock = Arc::new(TestClock::new(100));
    let channel = Arc::new(build_channel(clock.clone()));
    let old = channel.on_connected(Arc::new(NoopSender));
    let current = channel.on_connected(Arc::new(NoopSender));
    clock.set(105);
    channel
        .clone()
        .prepare_text_frame(old, heartbeat(&json!({"online":false})).to_string())
        .expect("retired");
    assert!(channel.is_ready());
    assert_eq!(channel.metrics_snapshot().last_heartbeat_unix, 100);
    channel.on_disconnected(old);
    assert!(channel.is_ready());
    clock.set(200);
    assert!(!channel.is_ready());
    let online = heartbeat(&json!({"online":true})).to_string();
    channel
        .clone()
        .prepare_text_frame(old, online.clone())
        .expect("late");
    assert!(!channel.is_ready());
    channel
        .clone()
        .prepare_text_frame(current, online.clone())
        .expect("current");
    assert!(channel.is_ready());
    channel.on_disconnected(current);
    channel
        .clone()
        .prepare_text_frame(current, online)
        .expect("disconnected");
    assert!(!channel.is_ready());
    assert_eq!(channel.metrics_snapshot().heartbeats, 1);
}

#[test]
fn readiness_ignores_wall_jumps_and_expires_only_after_timeout() {
    let clock = Arc::new(TestClock::new(0));
    let mut channel = build_channel(clock.clone());
    channel.config.heartbeat_timeout_secs = 5;
    let channel = Arc::new(channel);
    let id = channel.on_connected(Arc::new(NoopSender));
    assert!(channel.is_ready());
    for unix in [2_000_000_000, -100] {
        clock.set_wall(unix);
        assert!(channel.is_ready());
    }
    clock.set_monotonic(5);
    assert!(channel.is_ready());
    clock.set_monotonic(6);
    assert!(!channel.is_ready());
    channel
        .clone()
        .prepare_text_frame(id, heartbeat(&json!({"online":true})).to_string())
        .expect("heartbeat");
    assert_eq!(channel.metrics_snapshot().last_heartbeat_unix, -100);
    assert!(channel.is_ready());
    clock.set_wall(2_000_000_000);
    assert!(channel.is_ready());
    clock.set_monotonic(12);
    assert!(!channel.is_ready());
}

// Keep the runtime runnable while waiting for TCP so Tokio cannot auto-advance past a timer.
async fn drive_io<T>(future: impl Future<Output = T>) -> T {
    let start = Instant::now();
    tokio::pin!(future);
    loop {
        if let std::task::Poll::Ready(value) = futures_util::poll!(&mut future) {
            return value;
        }
        assert!(start.elapsed() < Duration::from_secs(10), "I/O stalled");
        tokio::task::yield_now().await;
    }
}

async fn wait_until(ready: impl Fn() -> bool + Send + Sync) {
    drive_io(async {
        while !ready() {
            tokio::task::yield_now().await;
        }
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn invalid_stream_times_out_then_valid_traffic_resets_reconnect_delay() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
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
    let mut peer = drive_io(accept(&listener)).await;
    wait_until(|| channel.metrics_snapshot().connected).await;
    clock.set(107);
    for n in 1..=24 {
        advance(Duration::from_millis(200)).await;
        drive_io(peer.send(Message::text(r#"{"post_type":"meta_event"}"#)))
            .await
            .expect("send");
        wait_until(|| channel.bad_frames.lock().expect("counts").values().next() == Some(&n)).await;
    }
    assert!(!channel.is_ready());
    assert!(channel.metrics_snapshot().connected);
    assert_eq!(channel.metrics_snapshot().last_heartbeat_unix, 100);
    advance(Duration::from_millis(201)).await;
    wait_until(|| channel.metrics_snapshot().reconnects == 1).await;
    assert!(!channel.metrics_snapshot().connected);
    drop(peer);
    reconnect_after(&listener, 1092).await;
    let mut peer = drive_io(accept(&listener)).await;
    wait_until(|| channel.metrics_snapshot().connected).await;
    for n in 1..=32 {
        advance(Duration::from_millis(200)).await;
        clock.set(114);
        drive_io(peer.send(Message::text(
            heartbeat(&json!({"online":true})).to_string(),
        )))
        .await
        .expect("send");
        wait_until(|| channel.metrics_snapshot().heartbeats == n).await;
    }
    let metrics = channel.metrics_snapshot();
    assert!(channel.is_ready());
    assert_eq!(
        (
            metrics.last_heartbeat_unix,
            metrics.reconnects,
            metrics.messages_in
        ),
        (114, 1, 0)
    );
    drop(peer);
    wait_until(|| channel.metrics_snapshot().reconnects == 2).await;
    reconnect_after(&listener, 500).await;
    let _next = drive_io(listener.accept()).await.expect("reconnect");
    cancel.cancel();
    drive_io(worker).await.expect("worker");
}

async fn accept(
    listener: &TcpListener,
) -> tokio_tungstenite::WebSocketStream<tokio::net::TcpStream> {
    let (socket, _) = listener.accept().await.expect("connect");
    tokio_tungstenite::accept_async(socket)
        .await
        .expect("upgrade")
}

async fn reconnect_after(listener: &TcpListener, millis: u64) {
    advance(Duration::from_millis(millis.saturating_sub(1))).await;
    tokio::task::yield_now().await;
    assert!(futures_util::poll!(Box::pin(listener.accept())).is_pending());
    advance(Duration::from_millis(2)).await;
}

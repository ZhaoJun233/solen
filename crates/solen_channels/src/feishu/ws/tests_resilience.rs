//! Loopback integration tests for fragments, ACK deadlines/busy/failure, reconnect generations
//! and zero-residue shutdown.

use super::super::pbbp2::{FRAME_METHOD_DATA, Frame, Header, decode_frame};
use super::tests_support::{
    DropFlag, EndpointReply, FRAME_WAIT, TestHandler, ack_code, ack_payload, base_config, biz_rt,
    build_client, data_frame, endpoint_ok, event_headers, expect_ping, json_bool, json_i64,
    json_str, pong_config, read_pbbp2, reply_pong, send_pbbp2, spawn_mock_endpoint, spawn_mock_ws,
};
use super::{FeishuWsAck, FeishuWsEvent};
use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{Barrier, mpsc};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_util::sync::CancellationToken;

async fn wait_for_flag(flag: &AtomicBool, timeout: Duration) -> bool {
    let deadline = Instant::now().checked_add(timeout);
    loop {
        if flag.load(Ordering::Acquire) {
            return true;
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "single end-to-end mock WSS scenario")]
async fn fragment_reassembly_rejects_conflict_and_oversize_over_wss() {
    let (ack_tx, mut ack_rx) = mpsc::channel::<Frame>(8);
    let ws = spawn_mock_ws(move |_idx, mut socket| {
        let ack_tx = ack_tx.clone();
        Box::pin(async move {
            let _ping = expect_ping(&mut socket, FRAME_WAIT).await;
            reply_pong(&mut socket, pong_config(30, -1, 1, 0)).await;
            for (seq_id, log_id, seq, payload) in [
                (301_u64, 1301_u64, 2_u32, b"gamma".as_slice()),
                (302, 1302, 0, b"alpha".as_slice()),
                (303, 1303, 0, b"alpha".as_slice()),
                (304, 1304, 1, b"beta".as_slice()),
            ] {
                let frame = data_frame(
                    seq_id,
                    log_id,
                    event_headers("msg-frag-10001", 3, seq),
                    payload,
                );
                assert!(send_pbbp2(&mut socket, frame).await);
            }
            let first = read_pbbp2(&mut socket, FRAME_WAIT).await.expect("frag ack");
            drop(ack_tx.send(first).await);
            // Conflicting duplicate seq payload clears pending state and answers 500.
            assert!(
                send_pbbp2(
                    &mut socket,
                    data_frame(401, 1401, event_headers("msg-conflict", 2, 0), b"one")
                )
                .await
            );
            assert!(
                send_pbbp2(
                    &mut socket,
                    data_frame(402, 1402, event_headers("msg-conflict", 2, 0), b"two")
                )
                .await
            );
            let conflict = read_pbbp2(&mut socket, FRAME_WAIT)
                .await
                .expect("conflict ack");
            drop(ack_tx.send(conflict).await);
            // Three 3000-byte fragments exceed ws_max_message_bytes (8192).
            let big = vec![b'x'; 3_000];
            for (seq_id, log_id, seq) in
                [(501_u64, 1501_u64, 0_u32), (502, 1502, 1), (503, 1503, 2)]
            {
                let frame = data_frame(seq_id, log_id, event_headers("msg-big", 3, seq), &big);
                assert!(send_pbbp2(&mut socket, frame).await);
            }
            let oversized = read_pbbp2(&mut socket, FRAME_WAIT).await.expect("big ack");
            drop(ack_tx.send(oversized).await);
            // Malformed protobuf is skipped without killing the connection.
            assert!(
                socket
                    .send(WsMessage::Binary(vec![0xFF_u8, 0xFE, 0xFD].into()))
                    .await
                    .is_ok()
            );
            assert!(
                send_pbbp2(
                    &mut socket,
                    data_frame(601, 1601, event_headers("msg-after-bad", 1, 0), b"ok")
                )
                .await
            );
            let after = read_pbbp2(&mut socket, FRAME_WAIT)
                .await
                .expect("after ack");
            drop(ack_tx.send(after).await);
            while let Some(Ok(message)) = socket.next().await {
                if matches!(message, WsMessage::Close(_)) {
                    break;
                }
            }
        })
    })
    .await;
    let endpoint = spawn_mock_endpoint(endpoint_ok(ws.port, pong_config(30, -1, 1, 0))).await;
    let handler = TestHandler::ok();
    let client = build_client(base_config(endpoint.port), Arc::clone(&handler));
    let cancel = CancellationToken::new();
    let task = client.spawn(cancel.clone());

    let mut acks = Vec::new();
    for _ in 0..4 {
        let ack = tokio::time::timeout(Duration::from_secs(3), ack_rx.recv())
            .await
            .expect("ack wait")
            .expect("ack channel");
        acks.push(ack);
    }
    let ack_ok = acks.first().expect("frag ack");
    assert_eq!(ack_code(ack_ok), Some(200));
    assert_eq!(ack_ok.seq_id, 304);
    assert_eq!(ack_ok.log_id, 1304);
    assert_eq!(ack_ok.header("message_id"), Some("msg-frag-10001"));
    assert_eq!(ack_ok.header("seq"), Some("1"));
    assert_eq!(ack_ok.header("sum"), Some("3"));
    assert!(biz_rt(ack_ok) < 3_000);

    let ack_conflict = acks.get(1).expect("conflict ack");
    assert_eq!(ack_code(ack_conflict), Some(500));
    assert_eq!(ack_conflict.seq_id, 402);
    assert_eq!(ack_conflict.header("message_id"), Some("msg-conflict"));
    assert!(biz_rt(ack_conflict) < 3_000);

    let ack_big = acks.get(2).expect("big ack");
    assert_eq!(ack_code(ack_big), Some(500));
    assert_eq!(ack_big.seq_id, 503);
    assert_eq!(ack_big.header("message_id"), Some("msg-big"));
    assert!(biz_rt(ack_big) < 3_000);

    let ack_after = acks.get(3).expect("after ack");
    assert_eq!(ack_code(ack_after), Some(200));
    assert_eq!(ack_after.seq_id, 601);

    let events = handler.events();
    assert_eq!(events.len(), 2);
    let first_event = events.first().expect("first event");
    assert_eq!(first_event.payload(), b"alphabetagamma".as_slice());
    assert_eq!(first_event.header("seq"), Some("1"));
    assert_eq!(first_event.frame.seq_id, 304);
    let second_event = events.get(1).expect("second event");
    assert_eq!(second_event.payload(), b"ok");

    let metrics = client.metrics_snapshot();
    assert!(metrics.fragments_rejected >= 2);
    assert!(metrics.bad_frames >= 1);
    assert_eq!(metrics.events_completed, 2);
    assert_eq!(metrics.acks_ok, 2);
    assert_eq!(metrics.acks_failed, 2);
    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("shutdown within 2s")
        .expect("join task");
}

#[tokio::test]
async fn handler_deadline_timeout_returns_500_and_cancels_pending_future() {
    let started = Arc::new(AtomicBool::new(false));
    let dropped = Arc::new(AtomicBool::new(false));
    let (ack_tx, mut ack_rx) = mpsc::channel::<(Frame, Duration)>(2);
    let ws = spawn_mock_ws(move |_idx, mut socket| {
        let ack_tx = ack_tx.clone();
        Box::pin(async move {
            let _ping = expect_ping(&mut socket, FRAME_WAIT).await;
            reply_pong(&mut socket, pong_config(30, -1, 1, 0)).await;
            let sent_at = Instant::now();
            assert!(
                send_pbbp2(
                    &mut socket,
                    data_frame(700, 1700, event_headers("msg-slow", 1, 0), b"slow")
                )
                .await
            );
            let ack = read_pbbp2(&mut socket, Duration::from_secs(3))
                .await
                .expect("timeout ack");
            drop(ack_tx.send((ack, sent_at.elapsed())).await);
            while let Some(Ok(message)) = socket.next().await {
                if matches!(message, WsMessage::Close(_)) {
                    break;
                }
            }
        })
    })
    .await;
    let endpoint = spawn_mock_endpoint(endpoint_ok(ws.port, pong_config(30, -1, 1, 0))).await;
    let started_flag = Arc::clone(&started);
    let dropped_flag = Arc::clone(&dropped);
    let handler = TestHandler::new(move |_| {
        let started = Arc::clone(&started_flag);
        let dropped = Arc::clone(&dropped_flag);
        Box::pin(async move {
            let _guard = DropFlag(dropped);
            started.store(true, Ordering::Release);
            std::future::pending::<FeishuWsAck>().await
        })
    });
    let mut config = base_config(endpoint.port);
    config.ws_ack_timeout_ms = 500;
    let client = build_client(config, handler);
    let cancel = CancellationToken::new();
    let task = client.spawn(cancel.clone());
    assert!(
        wait_for_flag(&started, Duration::from_secs(2)).await,
        "handler started"
    );
    let (ack, latency) = tokio::time::timeout(Duration::from_secs(3), ack_rx.recv())
        .await
        .expect("timeout ack wait")
        .expect("ack channel");
    assert_eq!(ack_code(&ack), Some(500));
    assert_eq!(ack.seq_id, 700);
    assert!(biz_rt(&ack) < 3_000);
    assert!(
        latency <= Duration::from_millis(900),
        "timeout ACK must respect the 500ms budget plus write margin: {latency:?}"
    );
    assert!(
        wait_for_flag(&dropped, Duration::from_secs(1)).await,
        "pending handler future must be dropped"
    );
    let metrics = client.metrics_snapshot();
    assert_eq!(metrics.ack_timeouts, 1);
    assert_eq!(metrics.acks_failed, 1);
    assert_eq!(metrics.acks_ok, 0);
    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("shutdown within 2s")
        .expect("join task");
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "single end-to-end mock WSS scenario")]
async fn busy_slots_and_handler_failure_return_500_while_successes_return_200() {
    let (ack_tx, mut ack_rx) = mpsc::channel::<Frame>(32);
    let release = Arc::new(tokio::sync::Notify::new());
    let release_server = Arc::clone(&release);
    let ws = spawn_mock_ws(move |_idx, mut socket| {
        let ack_tx = ack_tx.clone();
        let release = Arc::clone(&release_server);
        Box::pin(async move {
            let _ping = expect_ping(&mut socket, FRAME_WAIT).await;
            reply_pong(&mut socket, pong_config(30, -1, 1, 0)).await;
            for seq in 1_u64..=17 {
                let frame = data_frame(
                    seq,
                    seq.saturating_add(1_000),
                    event_headers(&format!("msg-{seq}"), 1, 0),
                    b"gate",
                );
                assert!(send_pbbp2(&mut socket, frame).await);
            }
            let busy = read_pbbp2(&mut socket, FRAME_WAIT).await.expect("busy ack");
            drop(ack_tx.send(busy).await);
            release.notified().await;
            assert!(
                send_pbbp2(
                    &mut socket,
                    data_frame(9_999, 19_999, event_headers("msg-fail", 1, 0), b"fail")
                )
                .await
            );
            for _ in 0..17 {
                let ack = read_pbbp2(&mut socket, FRAME_WAIT).await.expect("ack");
                drop(ack_tx.send(ack).await);
            }
            while let Some(Ok(message)) = socket.next().await {
                if matches!(message, WsMessage::Close(_)) {
                    break;
                }
            }
        })
    })
    .await;
    let endpoint = spawn_mock_endpoint(endpoint_ok(ws.port, pong_config(30, -1, 1, 0))).await;
    let barrier = Arc::new(Barrier::new(17));
    let invocations = Arc::new(AtomicUsize::new(0));
    let barrier_handler = Arc::clone(&barrier);
    let invocations_handler = Arc::clone(&invocations);
    let handler = TestHandler::new(move |event: FeishuWsEvent| {
        invocations_handler.fetch_add(1, Ordering::AcqRel);
        if event.frame.seq_id == 9_999 {
            return Box::pin(async {
                FeishuWsAck {
                    code: 403,
                    headers: vec![Header::new("x-fail", "1")],
                    data: json!({"err": true}),
                }
            });
        }
        let barrier = Arc::clone(&barrier_handler);
        Box::pin(async move {
            barrier.wait().await;
            FeishuWsAck::ok()
        })
    });
    let mut config = base_config(endpoint.port);
    config.ws_ack_timeout_ms = 3_000;
    let client = build_client(config, handler);
    let cancel = CancellationToken::new();
    let task = client.spawn(cancel.clone());

    let busy = tokio::time::timeout(Duration::from_secs(3), ack_rx.recv())
        .await
        .expect("busy ack wait")
        .expect("ack channel");
    assert_eq!(ack_code(&busy), Some(500));
    assert_eq!(busy.seq_id, 17);
    assert!(biz_rt(&busy) < 3_000);

    barrier.wait().await;
    release.notify_one();
    let mut codes_ok = 0_usize;
    let mut codes_fail = 0_usize;
    let mut failed = None;
    for _ in 0..17 {
        let ack = tokio::time::timeout(Duration::from_secs(3), ack_rx.recv())
            .await
            .expect("ack wait")
            .expect("ack channel");
        let payload = ack_payload(&ack);
        if json_i64(&payload, &["code"]) == Some(200) {
            codes_ok = codes_ok.saturating_add(1);
        } else {
            codes_fail = codes_fail.saturating_add(1);
            failed = Some(ack);
        }
    }
    assert_eq!(codes_ok, 16);
    assert_eq!(codes_fail, 1);
    let failed = failed.expect("failed ack");
    assert_eq!(failed.seq_id, 9_999);
    let payload = ack_payload(&failed);
    assert_eq!(json_i64(&payload, &["code"]), Some(500));
    assert_eq!(json_str(&payload, &["headers", "x-fail"]), Some("1"));
    assert_eq!(json_bool(&payload, &["data", "err"]), Some(true));
    assert_eq!(invocations.load(Ordering::Acquire), 17);
    let metrics = client.metrics_snapshot();
    assert_eq!(metrics.events_completed, 17);
    assert_eq!(metrics.acks_ok, 16);
    assert_eq!(metrics.acks_failed, 2);
    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("shutdown within 2s")
        .expect("join task");
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "single end-to-end mock WSS scenario")]
async fn reconnect_uses_new_generation_and_aborts_stale_handler_cleanly() {
    let stale_started = Arc::new(AtomicBool::new(false));
    let stale_dropped = Arc::new(AtomicBool::new(false));
    let (fresh_tx, mut fresh_rx) = mpsc::channel::<Frame>(2);
    let (done_tx, mut done_rx) = mpsc::channel::<()>(1);
    let started_for_server = Arc::clone(&stale_started);
    let ws = spawn_mock_ws(move |idx, mut socket| {
        let fresh_tx = fresh_tx.clone();
        let done_tx = done_tx.clone();
        let started = Arc::clone(&started_for_server);
        Box::pin(async move {
            let _ping = expect_ping(&mut socket, FRAME_WAIT).await;
            reply_pong(&mut socket, pong_config(30, -1, 1, 0)).await;
            if idx == 0 {
                assert!(
                    send_pbbp2(
                        &mut socket,
                        data_frame(900, 1900, event_headers("msg-stale", 1, 0), b"stale")
                    )
                    .await
                );
                assert!(
                    wait_for_flag(&started, Duration::from_secs(2)).await,
                    "stale handler started"
                );
                // Drop the connection without any ACK; the pending handler must be aborted.
            } else if idx == 1 {
                assert!(
                    send_pbbp2(
                        &mut socket,
                        data_frame(777, 1777, event_headers("msg-fresh", 1, 0), b"fresh")
                    )
                    .await
                );
                let ack = read_pbbp2(&mut socket, FRAME_WAIT)
                    .await
                    .expect("fresh ack");
                drop(fresh_tx.send(ack).await);
                let extra = tokio::time::timeout(
                    Duration::from_millis(300),
                    read_pbbp2(&mut socket, Duration::from_millis(300)),
                )
                .await;
                assert!(
                    matches!(extra, Err(_) | Ok(None)),
                    "stale generation must not write into the new connection"
                );
                let signalled = done_tx.send(()).await;
                assert!(signalled.is_ok());
                while let Some(Ok(message)) = socket.next().await {
                    if matches!(message, WsMessage::Close(_)) {
                        break;
                    }
                }
            }
        })
    })
    .await;
    let endpoint = spawn_mock_endpoint(endpoint_ok(ws.port, pong_config(30, -1, 1, 0))).await;
    let stale_started_handler = Arc::clone(&stale_started);
    let stale_dropped_handler = Arc::clone(&stale_dropped);
    let handler = TestHandler::new(move |event: FeishuWsEvent| {
        let payload = event.payload().to_vec();
        if payload == b"stale" {
            let started = Arc::clone(&stale_started_handler);
            let dropped = Arc::clone(&stale_dropped_handler);
            return Box::pin(async move {
                let _guard = DropFlag(dropped);
                started.store(true, Ordering::Release);
                std::future::pending::<FeishuWsAck>().await
            });
        }
        Box::pin(async { FeishuWsAck::ok() })
    });
    let mut config = base_config(endpoint.port);
    config.ws_ack_timeout_ms = 3_000;
    let client = build_client(config, Arc::clone(&handler));
    let cancel = CancellationToken::new();
    let task = client.spawn(cancel.clone());

    let fresh = tokio::time::timeout(Duration::from_secs(6), fresh_rx.recv())
        .await
        .expect("fresh ack wait")
        .expect("fresh channel");
    assert_eq!(ack_code(&fresh), Some(200));
    assert_eq!(fresh.seq_id, 777);
    assert!(biz_rt(&fresh) < 3_000);
    tokio::time::timeout(Duration::from_secs(2), done_rx.recv())
        .await
        .expect("server isolation check")
        .expect("done channel");
    assert!(
        wait_for_flag(&stale_dropped, Duration::from_secs(1)).await,
        "stale handler future must be dropped on generation change"
    );
    let metrics = client.metrics_snapshot();
    assert!(metrics.connections >= 2);
    assert!(metrics.reconnects >= 1);
    assert_eq!(handler.events().len(), 2);
    assert!(client.is_ready());
    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("shutdown within 2s")
        .expect("join task");
    assert!(!client.is_ready());
}

#[test]
fn reconnect_budget_semantics_cover_negative_zero_and_positive() {
    let mut infinite = super::ReconnectBudget::default();
    for _ in 0..100 {
        assert!(infinite.allow(-1));
    }
    let mut none = super::ReconnectBudget::default();
    assert!(!none.allow(0));
    let mut bounded = super::ReconnectBudget::default();
    assert!(bounded.allow(2));
    assert!(bounded.allow(2));
    assert!(!bounded.allow(2));
    // A changed server count resets the remaining budget.
    assert!(bounded.allow(1));
    assert!(!bounded.allow(1));
}

#[tokio::test]
async fn bounded_reconnect_count_retries_once_and_refetches_endpoint() {
    let ws = spawn_mock_ws(|_idx, mut socket| {
        Box::pin(async move {
            let _ping = expect_ping(&mut socket, FRAME_WAIT).await;
            reply_pong(&mut socket, pong_config(30, 1, 1, 0)).await;
            // Drop the connection immediately after Pong.
        })
    })
    .await;
    let endpoint = spawn_mock_endpoint(endpoint_ok(ws.port, pong_config(30, 1, 1, 0))).await;
    let client = build_client(base_config(endpoint.port), TestHandler::ok());
    let cancel = CancellationToken::new();
    let task = client.spawn(cancel.clone());
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("bounded reconnect should terminate")
        .expect("join task");
    let metrics = client.metrics_snapshot();
    assert_eq!(metrics.connections, 2);
    assert_eq!(metrics.reconnects, 1);
    assert!(metrics.reconnect_exhausted);
    assert!(!client.is_ready());
    assert_eq!(ws.connections.load(Ordering::Acquire), 2);
    let endpoint_requests = endpoint.requests.lock().expect("requests lock").len();
    assert_eq!(
        endpoint_requests, 2,
        "endpoint must be re-fetched per generation"
    );
    assert!(!cancel.is_cancelled());
}

#[tokio::test]
async fn shutdown_cancels_pending_handler_and_produces_no_ack_or_tasks() {
    let started = Arc::new(AtomicBool::new(false));
    let dropped = Arc::new(AtomicBool::new(false));
    let (count_tx, mut count_rx) = mpsc::channel::<u64>(1);
    let ws = spawn_mock_ws(move |_idx, mut socket| {
        let count_tx = count_tx.clone();
        Box::pin(async move {
            let _ping = expect_ping(&mut socket, FRAME_WAIT).await;
            reply_pong(&mut socket, pong_config(30, -1, 1, 0)).await;
            assert!(
                send_pbbp2(
                    &mut socket,
                    data_frame(800, 1800, event_headers("msg-cancel", 1, 0), b"cancel")
                )
                .await
            );
            let mut binaries = 0_u64;
            while let Some(Ok(message)) = socket.next().await {
                match message {
                    WsMessage::Binary(bytes) => {
                        if let Ok(frame) = decode_frame(bytes.as_ref(), 65_536)
                            && frame.method == FRAME_METHOD_DATA
                        {
                            binaries = binaries.saturating_add(1);
                        }
                    }
                    WsMessage::Close(_) => break,
                    WsMessage::Text(_)
                    | WsMessage::Ping(_)
                    | WsMessage::Pong(_)
                    | WsMessage::Frame(_) => {}
                }
            }
            let delivered = count_tx.send(binaries).await;
            assert!(delivered.is_ok());
        })
    })
    .await;
    let endpoint = spawn_mock_endpoint(endpoint_ok(ws.port, pong_config(30, -1, 1, 0))).await;
    let started_handler = Arc::clone(&started);
    let dropped_handler = Arc::clone(&dropped);
    let handler = TestHandler::new(move |_| {
        let started = Arc::clone(&started_handler);
        let dropped = Arc::clone(&dropped_handler);
        Box::pin(async move {
            let _guard = DropFlag(dropped);
            started.store(true, Ordering::Release);
            std::future::pending::<FeishuWsAck>().await
        })
    });
    let mut config = base_config(endpoint.port);
    config.ws_ack_timeout_ms = 3_000;
    let client = build_client(config, handler);
    let cancel = CancellationToken::new();
    let task = client.spawn(cancel.clone());
    assert!(
        wait_for_flag(&started, Duration::from_secs(2)).await,
        "handler started"
    );
    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("shutdown within 2s")
        .expect("join task");
    assert!(
        wait_for_flag(&dropped, Duration::from_secs(1)).await,
        "handler dropped on shutdown"
    );
    let binaries = tokio::time::timeout(Duration::from_secs(2), count_rx.recv())
        .await
        .expect("server close observed")
        .expect("count channel");
    assert_eq!(binaries, 0, "no ACK may be written after cancellation");
    assert!(!client.is_ready());
}

#[tokio::test]
async fn shutdown_interrupts_retry_backoff_and_stops_endpoint_requests() {
    let endpoint = spawn_mock_endpoint(EndpointReply::Status(
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
    ))
    .await;
    let client = build_client(base_config(endpoint.port), TestHandler::ok());
    let cancel = CancellationToken::new();
    let task = client.spawn(cancel.clone());
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(3))
        .expect("deadline");
    loop {
        let count = endpoint.requests.lock().expect("requests lock").len();
        if count >= 2 {
            break;
        }
        assert!(Instant::now() < deadline, "retries did not progress");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("shutdown within 2s")
        .expect("join task");
    let after_cancel = endpoint.requests.lock().expect("requests lock").len();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let settled = endpoint.requests.lock().expect("requests lock").len();
    assert_eq!(after_cancel, settled, "no requests after shutdown");
    let metrics = client.metrics_snapshot();
    assert!(metrics.reconnects >= 1);
    assert!(!client.is_ready());
}

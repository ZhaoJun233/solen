//! Loopback integration tests for discovery validation, golden frame lifecycle and Ping/Pong.

use super::super::pbbp2::{Frame, Header, MSG_TYPE_PING};
use super::tests_support::{
    APP_SECRET, EndpointReply, FRAME_WAIT, SERVICE_ID, StaticClock, StaticSecrets, TestHandler,
    ack_payload, base_config, biz_rt, build_client, endpoint_ok, expect_ping, json_bool, json_i64,
    json_str, pong_config, read_pbbp2, reply_pong, send_pbbp2, spawn_mock_endpoint, spawn_mock_ws,
    ws_url_for,
};
use super::{FeishuWs, FeishuWsAck, FeishuWsDeps};
use futures_util::StreamExt;
use serde_json::json;
use solen_core::config::{FeishuConfig, FeishuConnectionMode};
use solen_core::error::SolenError;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_util::sync::CancellationToken;

fn test_deps() -> FeishuWsDeps {
    FeishuWsDeps {
        secrets: Arc::new(StaticSecrets),
        clock: Arc::new(StaticClock::new(1_700_000_000)),
        handler: TestHandler::ok(),
    }
}

fn assert_secret_free(error: &SolenError) {
    let rendered = format!("{error} {error:?}");
    assert!(!rendered.contains(APP_SECRET), "secret leaked: {rendered}");
    assert!(!rendered.contains("ticket"), "ticket leaked: {rendered}");
    assert!(!rendered.contains("sign%2B"), "query leaked: {rendered}");
}

#[tokio::test]
async fn endpoint_discovery_requires_http_2xx_code_zero_and_valid_payload() {
    let cancel = CancellationToken::new();
    let cases = [
        EndpointReply::Status(axum::http::StatusCode::INTERNAL_SERVER_ERROR),
        EndpointReply::BizCode { code: 10_003 },
        EndpointReply::Raw("not-json".to_owned()),
        EndpointReply::Raw(
            r#"{"code":0,"data":{"URL":"wss://open.feishu.cn/ws?service_id=1"}}"#.to_owned(),
        ),
        EndpointReply::Ok {
            ws_url: "wss://open.feishu.cn/ws?ticket=no-service".to_owned(),
            config: json!({}),
        },
        EndpointReply::Ok {
            ws_url: "ws://open.feishu.cn/ws?service_id=1".to_owned(),
            config: json!({}),
        },
        EndpointReply::Ok {
            ws_url: ws_url_for(1, SERVICE_ID),
            config: json!({"PingInterval": 0}),
        },
        EndpointReply::Redirect("/redirected".to_owned()),
    ];
    for reply in cases {
        let endpoint = spawn_mock_endpoint(reply).await;
        let client = build_client(base_config(endpoint.port), TestHandler::ok());
        let error = client
            .fetch_endpoint_grant(&cancel)
            .await
            .expect_err("invalid discovery response must be rejected");
        assert_secret_free(&error);
        assert_eq!(
            endpoint
                .redirect_hits
                .load(std::sync::atomic::Ordering::Acquire),
            0
        );
        let requests = endpoint.requests.lock().expect("requests lock");
        assert_eq!(requests.len(), 1);
        let body = requests.first().expect("body");
        assert_eq!(json_str(body, &["AppID"]), Some("cli_synthetic"));
        assert_eq!(json_str(body, &["AppSecret"]), Some(APP_SECRET));
    }
}

#[tokio::test]
async fn endpoint_discovery_accepts_double_validated_verbatim_signed_url() {
    let cancel = CancellationToken::new();
    let raw_url = ws_url_for(1, 777);
    let endpoint = spawn_mock_endpoint(EndpointReply::Ok {
        ws_url: raw_url.clone(),
        config: pong_config(30, 1, 2, 3),
    })
    .await;
    let client = build_client(base_config(endpoint.port), TestHandler::ok());
    let grant = client
        .fetch_endpoint_grant(&cancel)
        .await
        .expect("valid discovery grant");
    assert_eq!(grant.ws_url.raw, raw_url);
    assert_eq!(grant.ws_url.service_id, 777);
    assert_eq!(grant.ws_url.host, "127.0.0.1");
    assert_eq!(grant.client_config.ping_interval_secs, 30);
    assert_eq!(grant.client_config.reconnect_count, 1);
    assert_eq!(grant.client_config.reconnect_interval_secs, 2);
    assert_eq!(grant.client_config.reconnect_nonce_secs, 3);
}

#[test]
fn constructor_validates_mode_limits_and_endpoint() {
    let mut config = FeishuConfig {
        mode: FeishuConnectionMode::Webhook,
        api_base: "https://open.feishu.cn".to_owned(),
        app_id: Some("cli_synthetic".to_owned()),
        app_secret_ref: Some("${FEISHU_APP_SECRET}".to_owned()),
        ..FeishuConfig::default()
    };
    assert!(FeishuWs::new(config.clone(), test_deps()).is_err());
    config.mode = FeishuConnectionMode::LongConnection;
    assert!(FeishuWs::new(config.clone(), test_deps()).is_ok());
    let mut bad_ack = config.clone();
    bad_ack.ws_ack_timeout_ms = 3_001;
    assert!(FeishuWs::new(bad_ack, test_deps()).is_err());
    let mut http = config.clone();
    http.api_base = "http://open.feishu.cn".to_owned();
    assert!(FeishuWs::new(http, test_deps()).is_err());
    let mut bad_bounds = config.clone();
    bad_bounds.ws_max_message_bytes = bad_bounds
        .ws_max_frame_bytes
        .checked_sub(1)
        .expect("frame bound");
    assert!(FeishuWs::new(bad_bounds, test_deps()).is_err());
    let mut untrusted = config.clone();
    untrusted.ws_endpoint_url = Some("https://example.com/callback/ws/endpoint".to_owned());
    assert!(FeishuWs::new(untrusted, test_deps()).is_err());
    let mut bad_app = config;
    bad_app.app_id = Some("bad app id".to_owned());
    assert!(FeishuWs::new(bad_app, test_deps()).is_err());
}

#[tokio::test]
async fn golden_event_frame_lifecycle_preserves_metadata_and_sends_deadline_ack() {
    let (ack_tx, mut ack_rx) = mpsc::channel::<Frame>(4);
    let event_payload =
        br#"{"schema":"2.0","header":{"event_type":"im.message.receive_v1"},"event":{}}"#;
    let golden_headers = vec![
        Header::new("type", "event"),
        Header::new("message_id", "msg-10001"),
        Header::new("sum", "1"),
        Header::new("seq", "0"),
        Header::new("trace_id", "trace-10001"),
    ];
    let event_frame = Frame {
        seq_id: 101,
        log_id: 202,
        service: 7,
        method: 1,
        headers: golden_headers,
        payload_encoding: Some("plain".to_owned()),
        payload_type: Some("json".to_owned()),
        payload: Some(event_payload.to_vec()),
        log_id_new: Some("log-new-101".to_owned()),
    };
    let server_event = event_frame.clone();
    let ws = spawn_mock_ws(move |_idx, mut socket| {
        let ack_tx = ack_tx.clone();
        let server_event = server_event.clone();
        Box::pin(async move {
            let ping = expect_ping(&mut socket, FRAME_WAIT).await;
            assert_eq!(ping.service, SERVICE_ID);
            reply_pong(&mut socket, pong_config(30, -1, 1, 0)).await;
            let sent_at = Instant::now();
            assert!(send_pbbp2(&mut socket, server_event).await);
            let ack = read_pbbp2(&mut socket, Duration::from_secs(3))
                .await
                .expect("ack frame");
            assert!(
                sent_at.elapsed() <= Duration::from_secs(3),
                "ack exceeded 3s"
            );
            drop(ack_tx.send(ack).await);
            while let Some(Ok(message)) = socket.next().await {
                if matches!(message, WsMessage::Close(_)) {
                    break;
                }
            }
        })
    })
    .await;
    let endpoint = spawn_mock_endpoint(endpoint_ok(ws.port, pong_config(30, -1, 1, 0))).await;
    let handler = TestHandler::new(|_| {
        Box::pin(async {
            FeishuWsAck::ok()
                .with_header("x-trace", "10001")
                .with_data(json!({"ok": true}))
        })
    });
    let client = build_client(base_config(endpoint.port), Arc::clone(&handler));
    let cancel = CancellationToken::new();
    let task = client.spawn(cancel.clone());
    let ack = tokio::time::timeout(Duration::from_secs(3), ack_rx.recv())
        .await
        .expect("ack wait")
        .expect("ack channel");

    assert_eq!(ack.seq_id, 101);
    assert_eq!(ack.log_id, 202);
    assert_eq!(ack.service, 7);
    assert_eq!(ack.method, 1);
    assert_eq!(ack.log_id_new.as_deref(), Some("log-new-101"));
    assert_eq!(ack.header("type"), Some("event"));
    assert_eq!(ack.header("message_id"), Some("msg-10001"));
    assert_eq!(ack.header("sum"), Some("1"));
    assert_eq!(ack.header("seq"), Some("0"));
    assert_eq!(ack.header("trace_id"), Some("trace-10001"));
    let rt = biz_rt(&ack);
    assert!(rt < 3_000, "biz_rt {rt} must stay within 3s");
    let payload = ack_payload(&ack);
    assert_eq!(json_i64(&payload, &["code"]), Some(200));
    assert_eq!(json_str(&payload, &["headers", "x-trace"]), Some("10001"));
    assert_eq!(json_bool(&payload, &["data", "ok"]), Some(true));

    let events = handler.events();
    assert_eq!(events.len(), 1);
    let event = events.first().expect("event");
    assert_eq!(event.frame, event_frame);
    assert_eq!(event.payload(), event_payload.as_slice());
    assert!(event.payload_json().is_some());
    assert_eq!(event.header("trace_id"), Some("trace-10001"));

    let metrics = client.metrics_snapshot();
    assert_eq!(metrics.connections, 1);
    assert!(metrics.pings_sent >= 1);
    assert!(metrics.pongs_received >= 1);
    assert_eq!(metrics.events_completed, 1);
    assert_eq!(metrics.acks_ok, 1);
    assert_eq!(metrics.acks_failed, 0);
    assert!(client.is_ready());

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("shutdown within 2s")
        .expect("join task");
    assert!(!client.is_ready());
}

#[tokio::test]
async fn ping_frame_carries_service_id_and_pong_updates_ping_interval() {
    let (ping_tx, mut ping_rx) = mpsc::channel::<(Instant, Frame, Duration, Frame)>(2);
    let ws = spawn_mock_ws(move |_idx, mut socket| {
        let ping_tx = ping_tx.clone();
        Box::pin(async move {
            let first = expect_ping(&mut socket, FRAME_WAIT).await;
            let pong_sent_at = Instant::now();
            reply_pong(&mut socket, pong_config(1, -1, 1, 0)).await;
            let second = expect_ping(&mut socket, Duration::from_secs(3)).await;
            drop(
                ping_tx
                    .send((pong_sent_at, first, pong_sent_at.elapsed(), second))
                    .await,
            );
            reply_pong(&mut socket, pong_config(30, -1, 1, 0)).await;
            while let Some(Ok(message)) = socket.next().await {
                if matches!(message, WsMessage::Close(_)) {
                    break;
                }
            }
        })
    })
    .await;
    let endpoint = spawn_mock_endpoint(endpoint_ok(ws.port, pong_config(30, -1, 1, 0))).await;
    let client = build_client(base_config(endpoint.port), TestHandler::ok());
    let cancel = CancellationToken::new();
    let task = client.spawn(cancel.clone());
    let (pong_sent_at, first, interval, second) =
        tokio::time::timeout(Duration::from_secs(4), ping_rx.recv())
            .await
            .expect("ping exchange")
            .expect("ping channel");
    assert_eq!(first.header("type"), Some(MSG_TYPE_PING));
    assert_eq!(first.service, SERVICE_ID);
    assert_eq!(first.method, 0);
    assert!(
        first.payload.is_none(),
        "ping carries service via frame.service"
    );
    assert_eq!(second.service, SERVICE_ID);
    assert_eq!(second.header("type"), Some(MSG_TYPE_PING));
    // Static config requests 5s; the Pong `PingInterval: 1` override must take effect.
    assert!(
        interval >= Duration::from_millis(800),
        "second ping too early: {interval:?}"
    );
    assert!(
        interval < Duration::from_millis(2_500),
        "second ping did not follow updated config: {interval:?}"
    );
    assert!(pong_sent_at.elapsed() < Duration::from_secs(3));
    let metrics = client.metrics_snapshot();
    assert!(metrics.pings_sent >= 2);
    assert!(metrics.pongs_received >= 1);
    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("shutdown within 2s")
        .expect("join task");
}

#[tokio::test]
async fn pong_timeout_with_zero_reconnect_count_stops_without_reconnecting() {
    let (ping_tx, mut ping_rx) = mpsc::channel::<Instant>(1);
    let ws = spawn_mock_ws(move |_idx, mut socket| {
        let ping_tx = ping_tx.clone();
        Box::pin(async move {
            let _ping = expect_ping(&mut socket, FRAME_WAIT).await;
            let delivered = ping_tx.send(Instant::now()).await;
            assert!(delivered.is_ok());
            // Never answer Pong; keep reading until the client gives up and closes.
            while socket.next().await.is_some() {}
        })
    })
    .await;
    let endpoint = spawn_mock_endpoint(endpoint_ok(ws.port, pong_config(30, 0, 1, 0))).await;
    let client = build_client(base_config(endpoint.port), TestHandler::ok());
    let cancel = CancellationToken::new();
    let task = client.spawn(cancel.clone());
    let ping_at = tokio::time::timeout(Duration::from_secs(3), ping_rx.recv())
        .await
        .expect("ping received")
        .expect("ping channel");
    tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .expect("pong timeout should stop loop with ReconnectCount=0")
        .expect("join task");
    let elapsed = ping_at.elapsed();
    assert!(elapsed >= Duration::from_millis(700), "elapsed {elapsed:?}");
    let metrics = client.metrics_snapshot();
    assert_eq!(metrics.connections, 1);
    assert_eq!(metrics.reconnects, 0);
    assert!(metrics.reconnect_exhausted);
    assert!(!client.is_ready());
    assert_eq!(ws.connections.load(std::sync::atomic::Ordering::Acquire), 1);
}

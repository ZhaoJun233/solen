//! Dual-mode gating: long-connection mode must never mount the Feishu webhook route.
use super::*;
use futures_util::{SinkExt, StreamExt};
use solen_channels::feishu::ws::{Frame, Header};
use tokio_tungstenite::{WebSocketStream, accept_async, tungstenite::Message};
type Socket = WebSocketStream<tokio::net::TcpStream>;

async fn connect(listener: &TcpListener) -> Socket {
    timeout(Duration::from_secs(6), async {
        let (stream, _) = listener.accept().await.expect("accept");
        let mut socket = accept_async(stream).await.expect("handshake");
        let Some(Ok(Message::Binary(bytes))) = socket.next().await else {
            panic!("missing ping")
        };
        let mut ping = Frame::decode(&bytes, 8192).expect("ping");
        assert_eq!(ping.header("type"), Some("ping"));
        ping.headers = vec![Header::new("type", "pong")];
        ping.payload = Some(b"{}".to_vec());
        socket
            .send(Message::Binary(ping.encode(8192).expect("pong").into()))
            .await
            .expect("pong");
        socket
    })
    .await
    .expect("discovery and handshake")
}

async fn exchange(ws: &mut Socket, id: &str, body: Vec<u8>, code: u16) {
    let frame = Frame {
        seq_id: 1,
        log_id: 2,
        service: 7,
        method: 1,
        headers: vec![
            Header::new("type", "event"),
            Header::new("message_id", id),
            Header::new("sum", "1"),
            Header::new("seq", "0"),
        ],
        payload_encoding: Some("utf-8".into()),
        payload_type: Some("json".into()),
        payload: Some(body),
        log_id_new: Some("fixture".into()),
    };
    timeout(Duration::from_secs(3), async {
        ws.send(Message::Binary(frame.encode(8192).expect("encode").into()))
            .await
            .expect("send");
        let Some(Ok(Message::Binary(bytes))) = ws.next().await else {
            panic!("missing binary ACK")
        };
        let ack = Frame::decode(&bytes, 8192).expect("decode");
        assert_eq!(ack.header("message_id"), Some(id));
        assert!(
            ack.header("biz_rt")
                .expect("timing")
                .parse::<u64>()
                .expect("ms")
                <= 3000
        );
        let payload: Value = serde_json::from_slice(&ack.payload.expect("payload")).expect("json");
        assert_eq!(payload.get("code"), Some(&json!(code)));
    })
    .await
    .expect("ACK deadline");
}
async fn send(ws: &mut Socket, id: &str, code: u16) {
    exchange(ws, id, event(id, None).to_string().into_bytes(), code).await;
}

use solen_core::config::{FeishuConnectionMode, QqOfficialConfig};

#[tokio::test]
async fn webhook_does_not_construct_a_socket_client() {
    let dir = TempDir::new().expect("dir");
    let cfg = config(dir.path());
    let platform = Arc::new(Platform::default());
    // A synthetic WS client would fail construction without a discovery port.
    let server =
        prepare_server_with_synthetic_feishu(&cfg, Arc::new(SystemClock), options(), platform)
            .await
            .expect("webhook only");
    let base = format!("http://{}", server.local_addr());
    let stop = server.shutdown_token();
    let run = tokio::spawn(server.run());
    ready(&base).await;
    stop.cancel();
    timeout(Duration::from_secs(5), run)
        .await
        .expect("shutdown")
        .expect("join")
        .expect("stop");
}

fn long_connection_config(dir: &Path) -> SolenConfig {
    let mut cfg = config(dir);
    cfg.channels.feishu.mode = FeishuConnectionMode::LongConnection;
    cfg.channels.feishu.allow_unencrypted_verification_token = false;
    cfg.channels.feishu.verification_token_ref = None;
    cfg.channels.feishu.encrypt_key_ref = None;
    cfg.channels.feishu.bot_open_id = Some("ou_fixture".into());
    cfg.channels.qq_official = QqOfficialConfig {
        enabled: true,
        app_id: Some("10001".into()),
        client_secret_ref: Some("${QQ}".into()),
        webhook_path: "/qq-hook".into(),
        max_outbound_chars: 100,
        ..QqOfficialConfig::default()
    };
    cfg
}

#[tokio::test]
async fn long_connection_mode_never_mounts_feishu_webhook_route() {
    let dir = TempDir::new().expect("dir");
    let mut cfg = long_connection_config(dir.path());
    cfg.engine.mailbox_capacity = 1;
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.expect("ws");
    let endpoint = TcpListener::bind("127.0.0.1:0").await.expect("endpoint");
    let addr = ws_listener.local_addr().expect("address");
    let platform = Arc::new(Platform {
        discovery: Some(endpoint.local_addr().expect("address").port()),
        ..Platform::default()
    });
    let discovery = tokio::spawn(async move {
        let response = json!({"code":0,"data":{
            "URL":format!("ws://{addr}/ws?service_id=7&ticket=fixture"),
            "ClientConfig":{"PingInterval":60,"ReconnectInterval":1,"ReconnectNonce":0,"ReconnectCount":2}
        }});
        let app = Router::new().route(
            "/callback/ws/endpoint",
            post(move || async move { Json(response) }),
        );
        axum::serve(endpoint, app).await.expect("discovery");
    });
    let mock = model(&mut cfg, platform.clone()).await;
    let server = prepare_server_with_synthetic_feishu(
        &cfg,
        Arc::new(SystemClock),
        options(),
        platform.clone(),
    )
    .await
    .expect("server");
    set_group_rule(server.storage(), PrincipalRole::Member, 1).await;
    let stop = server.shutdown_token();
    let base = format!("http://{}", server.local_addr());
    let run = tokio::spawn(server.run());
    let mut ws = connect(&ws_listener).await;
    ready(&base).await;
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client");
    let feishu = client
        .post(format!("{base}{}", cfg.channels.feishu.webhook_path))
        .json(&event("lc", None))
        .send()
        .await
        .expect("feishu request");
    assert_eq!(feishu.status(), StatusCode::NOT_FOUND);
    let qq = client
        .post(format!("{base}{}", cfg.channels.qq_official.webhook_path))
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .expect("qq request");
    assert_eq!(qq.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(platform.tokens.load(Ordering::Relaxed), 0);
    send(&mut ws, "lc", 200).await;
    timeout(Duration::from_secs(5), platform.replied.notified())
        .await
        .expect("reply");
    ws.close(None).await.expect("disconnect");
    let mut ws = connect(&ws_listener).await;
    send(&mut ws, "lc", 200).await;
    let mut foreign = event("foreign", None);
    *foreign.pointer_mut("/header/app_id").expect("app") = json!("other");
    exchange(&mut ws, "foreign", foreign.to_string().into_bytes(), 200).await;
    exchange(&mut ws, "bad", b"{".to_vec(), 200).await;
    send(&mut ws, "slow", 200).await;
    timeout(Duration::from_secs(5), platform.downloading.notified())
        .await
        .expect("actor blocked");
    assert_eq!(*platform.replies.lock().expect("replies"), ["lc"]);
    assert_eq!(platform.prompts.lock().expect("calls").len(), 1);
    send(&mut ws, "queued", 200).await;
    send(&mut ws, "overflow", 500).await;
    platform.release.notify_one();
    stop.cancel();
    timeout(Duration::from_secs(5), run)
        .await
        .expect("bounded shutdown")
        .expect("join")
        .expect("stop");
    assert!(matches!(
        timeout(Duration::from_secs(2), ws.next())
            .await
            .expect("socket shutdown"),
        Some(Ok(Message::Close(_))) | None
    ));
    for task in [mock, discovery] {
        task.abort();
        assert!(task.await.expect_err("cancel").is_cancelled());
    }
}

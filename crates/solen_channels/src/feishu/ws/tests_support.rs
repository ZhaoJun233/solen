//! Shared loopback mocks and fixtures for long-connection integration tests.

use super::super::pbbp2::{
    FRAME_METHOD_CONTROL, FRAME_METHOD_DATA, Frame, HEADER_TYPE, Header, MSG_TYPE_PING,
    MSG_TYPE_PONG, decode_frame, encode_frame,
};
use super::{FeishuWs, FeishuWsAck, FeishuWsDeps, FeishuWsEvent, FeishuWsEventHandler};
use aster_forge_utils::time::TimeSource;
use axum::Json;
use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use solen_core::config::{FeishuConfig, FeishuConnectionMode};
use solen_core::error::SolenError;
use solen_core::ports::{BoxFuture, SecretStore, SecretValue};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message as WsMessage;

/// Synthetic discovery service identifier used in signed mock URLs.
pub const SERVICE_ID: i32 = 4_242;
/// Synthetic app secret value resolved from the in-memory store.
pub const APP_SECRET: &str = "synthetic-app-secret-10001";
/// Generous per-test frame wait.
pub const FRAME_WAIT: Duration = Duration::from_secs(3);

pub struct StaticClock(AtomicI64);

impl StaticClock {
    pub fn new(ts: i64) -> Self {
        Self(AtomicI64::new(ts))
    }
}

impl TimeSource for StaticClock {
    fn now(&self) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::from_timestamp(self.0.load(Ordering::Acquire), 0).expect("timestamp")
    }
}

pub struct StaticSecrets;

impl SecretStore for StaticSecrets {
    fn resolve<'a>(
        &'a self,
        secret_ref: &'a str,
    ) -> BoxFuture<'a, Result<Option<SecretValue>, SolenError>> {
        Box::pin(async move {
            Ok((secret_ref == "${FEISHU_APP_SECRET}").then(|| SecretValue::new(APP_SECRET)))
        })
    }

    fn put<'a>(
        &'a self,
        _name: &'a str,
        _value: &'a SecretValue,
        _updated_unix: i64,
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async { Ok(()) })
    }

    fn delete<'a>(&'a self, _name: &'a str) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async { Ok(()) })
    }

    fn list_names(&self) -> BoxFuture<'_, Result<Vec<String>, SolenError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

pub struct TestHandler {
    pub events: Mutex<Vec<FeishuWsEvent>>,
    behavior: Box<dyn Fn(FeishuWsEvent) -> BoxFuture<'static, FeishuWsAck> + Send + Sync>,
}

impl TestHandler {
    pub fn new(
        behavior: impl Fn(FeishuWsEvent) -> BoxFuture<'static, FeishuWsAck> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            events: Mutex::new(Vec::new()),
            behavior: Box::new(behavior),
        })
    }

    pub fn ok() -> Arc<Self> {
        Self::new(|_| Box::pin(async { FeishuWsAck::ok() }))
    }

    pub fn events(&self) -> Vec<FeishuWsEvent> {
        self.events.lock().expect("events lock").clone()
    }
}

impl FeishuWsEventHandler for TestHandler {
    fn handle_event(&self, event: FeishuWsEvent) -> BoxFuture<'_, FeishuWsAck> {
        self.events.lock().expect("events lock").push(event.clone());
        (self.behavior)(event)
    }
}

pub struct DropFlag(pub Arc<AtomicBool>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

pub fn base_config(endpoint_port: u16) -> FeishuConfig {
    FeishuConfig {
        enabled: true,
        mode: FeishuConnectionMode::LongConnection,
        api_base: format!("http://127.0.0.1:{endpoint_port}"),
        ws_endpoint_url: None,
        ws_connect_timeout_ms: 3_000,
        ws_max_frame_bytes: 4_096,
        ws_max_message_bytes: 8_192,
        ws_ping_interval_secs: 5,
        ws_pong_timeout_secs: 1,
        ws_ack_timeout_ms: 1_000,
        ws_reconnect_initial_ms: 50,
        ws_reconnect_max_ms: 400,
        app_id: Some("cli_synthetic".to_owned()),
        app_secret_ref: Some("${FEISHU_APP_SECRET}".to_owned()),
        ..FeishuConfig::default()
    }
}

pub fn ws_url_for(ws_port: u16, service_id: i32) -> String {
    format!(
        "ws://127.0.0.1:{ws_port}/ws/v2?fpid=1&device_id=dev-10001&service_id={service_id}&ticket=sign%2B10001&access_key=key"
    )
}

pub fn endpoint_ok(ws_port: u16, config: Value) -> EndpointReply {
    EndpointReply::Ok {
        ws_url: ws_url_for(ws_port, SERVICE_ID),
        config,
    }
}

pub fn pong_config(ping: u64, count: i64, interval: u64, nonce: u64) -> Value {
    json!({
        "PingInterval": ping,
        "ReconnectCount": count,
        "ReconnectInterval": interval,
        "ReconnectNonce": nonce,
    })
}

pub fn build_client(config: FeishuConfig, handler: Arc<TestHandler>) -> Arc<FeishuWs> {
    let deps = FeishuWsDeps {
        secrets: Arc::new(StaticSecrets),
        clock: Arc::new(StaticClock::new(1_700_000_000)),
        handler,
    };
    Arc::new(FeishuWs::new_for_loopback_test(config, deps).expect("build loopback ws client"))
}

#[derive(Clone)]
pub enum EndpointReply {
    Ok { ws_url: String, config: Value },
    BizCode { code: i64 },
    Status(StatusCode),
    Redirect(String),
    Raw(String),
}

#[derive(Clone)]
struct EndpointState {
    reply: EndpointReply,
    requests: Arc<Mutex<Vec<Value>>>,
    redirect_hits: Arc<AtomicU64>,
}

async fn handle_endpoint(State(state): State<EndpointState>, Json(body): Json<Value>) -> Response {
    state.requests.lock().expect("requests lock").push(body);
    match &state.reply {
        EndpointReply::Ok { ws_url, config } => (
            StatusCode::OK,
            Json(json!({
                "code": 0,
                "msg": "ok",
                "data": {"URL": ws_url, "ClientConfig": config},
            })),
        )
            .into_response(),
        EndpointReply::BizCode { code } => (
            StatusCode::OK,
            Json(json!({"code": code, "msg": "rejected", "data": {}})),
        )
            .into_response(),
        EndpointReply::Status(status) => (
            *status,
            Json(json!({
                "code": 0,
                "msg": "ok",
                "data": {"URL": "", "ClientConfig": {}},
            })),
        )
            .into_response(),
        EndpointReply::Redirect(target) => (
            StatusCode::FOUND,
            [(axum::http::header::LOCATION, target.clone())],
        )
            .into_response(),
        EndpointReply::Raw(raw) => (StatusCode::OK, raw.clone()).into_response(),
    }
}

async fn handle_redirected(State(state): State<EndpointState>) -> Response {
    state.redirect_hits.fetch_add(1, Ordering::AcqRel);
    (
        StatusCode::OK,
        Json(json!({
            "code": 0,
            "msg": "ok",
            "data": {
                "URL": "wss://open.feishu.cn/ws/v2?service_id=1",
                "ClientConfig": {},
            },
        })),
    )
        .into_response()
}

pub struct MockEndpoint {
    pub port: u16,
    pub requests: Arc<Mutex<Vec<Value>>>,
    pub redirect_hits: Arc<AtomicU64>,
    handle: JoinHandle<()>,
}

impl Drop for MockEndpoint {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

pub async fn spawn_mock_endpoint(reply: EndpointReply) -> MockEndpoint {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let redirect_hits = Arc::new(AtomicU64::new(0));
    let state = EndpointState {
        reply,
        requests: Arc::clone(&requests),
        redirect_hits: Arc::clone(&redirect_hits),
    };
    let app = Router::new()
        .route("/callback/ws/endpoint", post(handle_endpoint))
        .route("/redirected", post(handle_redirected))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind endpoint");
    let port = listener.local_addr().expect("endpoint addr").port();
    let handle = tokio::spawn(async move {
        drop(axum::serve(listener, app).await);
    });
    MockEndpoint {
        port,
        requests,
        redirect_hits,
        handle,
    }
}

pub type Scenario =
    Arc<dyn Fn(usize, WebSocketStream<TcpStream>) -> BoxFuture<'static, ()> + Send + Sync>;

pub struct MockWsServer {
    pub port: u16,
    pub connections: Arc<AtomicU64>,
    handle: JoinHandle<()>,
}

impl Drop for MockWsServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

pub async fn spawn_mock_ws(
    scenario: impl Fn(usize, WebSocketStream<TcpStream>) -> BoxFuture<'static, ()>
    + Send
    + Sync
    + 'static,
) -> MockWsServer {
    let scenario: Scenario = Arc::new(scenario);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ws");
    let port = listener.local_addr().expect("ws addr").port();
    let connections = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&connections);
    let handle = tokio::spawn(async move {
        let mut index = 0_usize;
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            counter.fetch_add(1, Ordering::AcqRel);
            let scenario = Arc::clone(&scenario);
            let current = index;
            index = index.saturating_add(1);
            tokio::spawn(async move {
                if let Ok(ws) = tokio_tungstenite::accept_async(tcp).await {
                    scenario(current, ws).await;
                }
            });
        }
    });
    MockWsServer {
        port,
        connections,
        handle,
    }
}

pub async fn read_pbbp2(ws: &mut WebSocketStream<TcpStream>, wait: Duration) -> Option<Frame> {
    loop {
        let next = tokio::time::timeout(wait, ws.next()).await.ok()?;
        let message = next?.ok()?;
        match message {
            WsMessage::Binary(bytes) => {
                return decode_frame(bytes.as_ref(), 65_536).ok();
            }
            WsMessage::Close(_) => return None,
            WsMessage::Text(_) | WsMessage::Ping(_) | WsMessage::Pong(_) | WsMessage::Frame(_) => {}
        }
    }
}

pub async fn send_pbbp2(ws: &mut WebSocketStream<TcpStream>, frame: Frame) -> bool {
    let Ok(bytes) = encode_frame(&frame, 65_536) else {
        return false;
    };
    ws.send(WsMessage::Binary(bytes.into())).await.is_ok()
}

pub async fn expect_ping(ws: &mut WebSocketStream<TcpStream>, wait: Duration) -> Frame {
    let frame = read_pbbp2(ws, wait).await.expect("expected ping frame");
    assert!(frame.is_control());
    assert_eq!(frame.header(HEADER_TYPE), Some(MSG_TYPE_PING));
    frame
}

pub async fn reply_pong(ws: &mut WebSocketStream<TcpStream>, config: Value) {
    let frame = Frame {
        seq_id: 0,
        log_id: 0,
        service: SERVICE_ID,
        method: FRAME_METHOD_CONTROL,
        headers: vec![Header::new(HEADER_TYPE, MSG_TYPE_PONG)],
        payload: Some(config.to_string().into_bytes()),
        ..Frame::default()
    };
    assert!(send_pbbp2(ws, frame).await, "pong send");
}

pub fn data_frame(seq_id: u64, log_id: u64, headers: Vec<Header>, payload: &[u8]) -> Frame {
    Frame {
        seq_id,
        log_id,
        service: 7,
        method: FRAME_METHOD_DATA,
        headers,
        payload_encoding: None,
        payload_type: Some("json".to_owned()),
        payload: Some(payload.to_vec()),
        log_id_new: Some("log-new-10001".to_owned()),
    }
}

pub fn event_headers(message_id: &str, sum: u32, seq: u32) -> Vec<Header> {
    vec![
        Header::new(HEADER_TYPE, super::super::pbbp2::MSG_TYPE_EVENT),
        Header::new("message_id", message_id),
        Header::new("sum", sum.to_string()),
        Header::new("seq", seq.to_string()),
        Header::new("trace_id", "trace-10001"),
    ]
}

pub fn ack_payload(frame: &Frame) -> Value {
    serde_json::from_slice(frame.payload.as_deref().unwrap_or_default()).expect("ack json payload")
}

pub fn biz_rt(frame: &Frame) -> u64 {
    let mut count = 0_usize;
    let mut value = None;
    for header in &frame.headers {
        if header.key == "biz_rt" {
            count = count.saturating_add(1);
            value = header.value.parse::<u64>().ok();
        }
    }
    assert_eq!(count, 1, "exactly one biz_rt header expected");
    value.expect("numeric biz_rt")
}

fn json_at<'a>(value: &'a Value, path: &[&str]) -> Option<&'a Value> {
    let mut current = value;
    for key in path {
        current = current.get(*key)?;
    }
    Some(current)
}

pub fn json_i64(value: &Value, path: &[&str]) -> Option<i64> {
    json_at(value, path).and_then(Value::as_i64)
}

pub fn json_str<'a>(value: &'a Value, path: &[&str]) -> Option<&'a str> {
    json_at(value, path).and_then(Value::as_str)
}

pub fn json_bool(value: &Value, path: &[&str]) -> Option<bool> {
    json_at(value, path).and_then(Value::as_bool)
}

pub fn ack_code(frame: &Frame) -> Option<i64> {
    json_i64(&ack_payload(frame), &["code"])
}

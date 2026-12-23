//! Phase 3 end-to-end verification: `OneBot` v11 forward/reverse WS & HTTP API, SSRF image
//! degradation, quote lookup, Markdown chunking, `official:` domain isolation, group debounce &
//! mute, rolling `fast` summaries, `inbound_dedup` TTL cleanup, and high-frequency stability.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aster_forge_crypto::MasterKey;
use aster_forge_utils::time::TimeSource;
use axum::extract::ws::{Message as AxumWsMsg, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use futures_util::{SinkExt as _, StreamExt as _};
use serde_json::{Value, json};
use solen_core::channel::{ChannelKind, ConversationKey};
use solen_core::config::{
    EnvOverrides, ModelRouteCandidate, OneBotConnectionMode, OneBotV11Config, PortPolicy,
    ProviderEndpointConfig, ProviderProtocol, SolenConfig,
};
use solen_core::content::ContentBlock;
use solen_core::error::ErrorKind;
use solen_core::policy::{ChatVisibility, PrincipalRole};
use solen_core::ports::{
    AccessRule, AccessRuleRepo, ConversationRecord, ConversationRepo, ConversationSummary,
    DedupRepo, DedupStatus, InboundMessage, MemoryFact, MemoryRepo, OutboundMessage, SecretStore,
    SecretValue,
};
use solen_engine::{EngineRuntime, PacingDecision, TurnOutcome};
use solen_server::prepare_server_with_storage_options;
use solen_storage::{MasterKeySource, SolenStorage, StorageOpenOptions, load_config_from_str};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message as ClientWsMsg;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;

struct CaptureWs(tokio::sync::mpsc::Sender<InboundMessage>);

impl solen_core::ports::InboundDispatchPort for CaptureWs {
    fn dispatch(
        &self,
        message: InboundMessage,
    ) -> solen_core::ports::BoxFuture<'_, Result<(), solen_core::error::SolenError>> {
        Box::pin(async move {
            self.0.send(message).await.expect("test receiver");
            Ok(())
        })
    }
}

fn ws_message(id: i64, message: impl Into<Value>) -> ClientWsMsg {
    let message = message.into();
    let payload = json!({"post_type":"message","message_type":"private","self_id":10000,"user_id":id,"message_id":id,"message":message});
    ClientWsMsg::Text(payload.to_string().into())
}

async fn exchange_quote<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    peer: &mut tokio_tungstenite::WebSocketStream<S>,
    capture: Option<&mut tokio::sync::mpsc::Receiver<InboundMessage>>,
) {
    let reply = json!([{"type":"reply", "data":{"id":"10003"}}, {"type":"text","data":{"text":"question"}}]);
    peer.send(ws_message(10001, reply))
        .await
        .expect("send reply");
    let request = peer.next().await.expect("get_msg").expect("frame");
    let action: Value = serde_json::from_str(request.to_text().expect("text")).expect("action");
    assert_eq!(action.get("action"), Some(&json!("get_msg")));
    assert_eq!(action.pointer("/params/message_id"), Some(&json!(10003)));
    let Some(rx) = capture else { return }; // Leave the lookup pending across shutdown.
    peer.send(ws_message(10002, json!("other conversation")))
        .await
        .expect("send interleaved");
    let other = rx.recv().await.expect("independent dispatch");
    assert_eq!(other.sender_id, "10002");
    let response = json!({"status":"ok", "retcode":0, "echo":action.get("echo"), "data":{"message":"preview-10003"}});
    peer.send(ClientWsMsg::Text(response.to_string().into()))
        .await
        .expect("send response");
    let quoted = rx.recv().await.expect("quoted dispatch");
    assert!(quoted.blocks.iter().any(|block| matches!(block,
        ContentBlock::QuoteRef { quoted_message_id, preview: Some(text) } if quoted_message_id == "10003" && text == "preview-10003")));
}

async fn exercise_pure_ws(mode: OneBotConnectionMode) {
    let dir = TempDir::new().expect("temp");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listen");
    let addr = listener.local_addr().expect("addr");
    let mut cfg = base_config(dir.path().to_path_buf(), addr);
    cfg.channels.onebot_v11 = OneBotV11Config {
        enabled: true,
        mode,
        http_api_url: None,
        http_timeout_ms: 10_000,
        ws_url: (mode == OneBotConnectionMode::ForwardWs).then(|| format!("ws://{addr}/ws")),
        access_token_ref: (mode == OneBotConnectionMode::ReverseWs)
            .then(|| "onebot_access_token".to_owned()),
        ..OneBotV11Config::default()
    };
    // First retain the actual engine sink, then re-open the very same directory for capture.
    for inspect_preview in [false, true] {
        let server = prepare_server_with_storage_options(
            &cfg,
            Arc::new(VirtualClock::new(1_700_000_000)),
            test_storage_options(),
        )
        .await
        .expect("prepare without stale instance lock");
        let endpoint = server.local_addr();
        let shutdown = server.shutdown_token();
        let onebot = server.onebot_channel().expect("onebot");
        let weak = Arc::downgrade(onebot);
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        if inspect_preview {
            onebot.set_inbound_sink(Arc::new(CaptureWs(tx)));
        }
        if mode == OneBotConnectionMode::ReverseWs {
            server
                .storage()
                .put(
                    "onebot_access_token",
                    &SecretValue::new("test-token"),
                    1_700_000_000,
                )
                .await
                .expect("fixture secret");
        }
        let running = tokio::spawn(server.run());
        let mut peer = if mode == OneBotConnectionMode::ForwardWs {
            let (stream, _) = listener.accept().await.expect("forward client");
            tokio_tungstenite::accept_async(tokio_tungstenite::MaybeTlsStream::Plain(stream))
                .await
                .expect("upgrade")
        } else {
            let mut request = format!("ws://{endpoint}/channels/onebot/ws")
                .into_client_request()
                .expect("reverse request");
            request.headers_mut().insert(
                header::AUTHORIZATION,
                "Bearer test-token".parse().expect("test header"),
            );
            tokio_tungstenite::connect_async(request)
                .await
                .expect("reverse client")
                .0
        };
        tokio::time::timeout(
            Duration::from_secs(3),
            exchange_quote(&mut peer, inspect_preview.then_some(&mut rx)),
        )
        .await
        .expect("quote and other message must finish before API timeout");
        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(4), running)
            .await
            .expect("shutdown with socket open")
            .expect("join")
            .expect("clean shutdown");
        assert_eq!(weak.strong_count(), 0, "channel retained after shutdown");
        drop(peer);
    }
}

#[tokio::test]
async fn forward_ws_pure_quote_parallel_dispatch_and_immediate_reopen() {
    Box::pin(tokio::time::timeout(
        Duration::from_secs(25),
        exercise_pure_ws(OneBotConnectionMode::ForwardWs),
    ))
    .await
    .expect("forward lifecycle");
}

#[tokio::test]
async fn reverse_ws_pure_quote_parallel_dispatch_and_immediate_reopen() {
    Box::pin(tokio::time::timeout(
        Duration::from_secs(25),
        exercise_pure_ws(OneBotConnectionMode::ReverseWs),
    ))
    .await
    .expect("reverse lifecycle");
}

struct HeldImage(tokio::sync::mpsc::Sender<()>, Arc<tokio::sync::Semaphore>);

impl solen_channels::ImageFetchPort for HeldImage {
    fn fetch_image<'a>(
        &'a self,
        _: &'a str,
        _: usize,
    ) -> solen_core::ports::BoxFuture<
        'a,
        Result<solen_core::content::BoundedImage, solen_channels::ImageFetchError>,
    > {
        Box::pin(async move {
            let _active = self.1.try_acquire().expect("bounded fetch concurrency");
            self.0.send(()).await.expect("image started");
            std::future::pending().await
        })
    }
}

#[tokio::test]
async fn slow_image_does_not_block_ws_quote_and_is_joined_on_cancel() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listen");
    let addr = listener.local_addr().expect("addr");
    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    let (started, mut seen) = tokio::sync::mpsc::channel(1);
    let active = Arc::new(tokio::sync::Semaphore::new(1));
    let channel = Arc::new(
        solen_channels::OneBotV11Channel::new(
            OneBotV11Config {
                enabled: true,
                mode: OneBotConnectionMode::ForwardWs,
                ws_url: Some(format!("ws://{addr}/ws")),
                ..OneBotV11Config::default()
            },
            solen_channels::OneBotChannelDeps {
                time_source: Arc::new(VirtualClock::new(1_700_000_000)),
                secret_store: None,
                inbound_sink: Some(Arc::new(CaptureWs(tx))),
                image_fetcher: Some(Arc::new(HeldImage(started, Arc::clone(&active)))),
            },
        )
        .expect("channel"),
    );
    let stop = tokio_util::sync::CancellationToken::new();
    let task = channel.spawn_forward_ws(stop.clone());
    tokio::time::timeout(Duration::from_secs(4), async {
        let (stream, _) = listener.accept().await.expect("forward");
        let mut peer = tokio_tungstenite::accept_async(stream).await.expect("upgrade");
        peer.send(ws_message(10004, json!([{"type":"image", "data":{"url":"https://example.com/test.png","file":"test.png"}}]))).await.expect("send image");
        seen.recv().await.expect("fetch started");
        exchange_quote(&mut peer, Some(&mut rx)).await;
        assert_eq!(active.available_permits(), 0);
        stop.cancel();
        task.await.expect("joined");
        assert_eq!(active.available_permits(), 1);
    }).await.expect("image must not stall the socket");
}

#[tokio::test]
async fn invalid_forward_header_never_opens_a_socket() {
    let dir = TempDir::new().expect("temp");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listen");
    let addr = listener.local_addr().expect("addr");
    let cfg = base_config(dir.path().to_path_buf(), addr);
    let server = prepare_server_with_storage_options(
        &cfg,
        Arc::new(VirtualClock::new(1_700_000_000)),
        test_storage_options(),
    )
    .await
    .expect("prepare");
    server
        .storage()
        .put(
            "onebot_access_token",
            &SecretValue::new("test\r\ninvalid"),
            1_700_000_000,
        )
        .await
        .expect("fixture secret");
    let channel = Arc::new(
        solen_channels::OneBotV11Channel::new(
            OneBotV11Config {
                enabled: true,
                mode: OneBotConnectionMode::ForwardWs,
                ws_url: Some(format!("ws://{addr}/ws")),
                access_token_ref: Some("onebot_access_token".into()),
                reconnect_initial_ms: 50,
                reconnect_max_ms: 100,
                ..OneBotV11Config::default()
            },
            solen_channels::OneBotChannelDeps {
                time_source: Arc::new(VirtualClock::new(1_700_000_000)),
                secret_store: Some(Arc::new(server.storage().clone())),
                inbound_sink: None,
                image_fetcher: None,
            },
        )
        .expect("channel"),
    );
    let stop = tokio_util::sync::CancellationToken::new();
    let task = Arc::clone(&channel).spawn_forward_ws(stop.clone());
    assert!(
        tokio::time::timeout(Duration::from_secs(1), listener.accept())
            .await
            .is_err()
    );
    assert!(channel.metrics_snapshot().reconnects > 0);
    stop.cancel();
    task.await.expect("joined");
    drop(channel);
    server.shutdown_token().cancel();
    server.run().await.expect("shutdown");
}

struct VirtualClock(AtomicI64);
impl VirtualClock {
    fn new(unix: i64) -> Self {
        Self(AtomicI64::new(unix))
    }
    fn advance(&self, delta: i64) {
        self.0.fetch_add(delta, Ordering::AcqRel);
    }
}
impl TimeSource for VirtualClock {
    fn now(&self) -> DateTime<Utc> {
        DateTime::<Utc>::from_timestamp(self.0.load(Ordering::Acquire), 0).expect("valid ts")
    }
}

fn test_storage_options() -> StorageOpenOptions {
    let key =
        MasterKey::new("solen-phase3-e2e-master-key-10001-abcdef0123456789").expect("master key");
    StorageOpenOptions {
        master_key: MasterKeySource::Explicit(key),
        env_lookup: Some(Arc::new(|_k| None)),
        reader_pool_size: 2,
    }
}

fn openai_sse_reply(text: &str) -> String {
    let chunk = json!({"id":"chatcmpl-p3","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant","content":text},"finish_reason":null}]});
    let done = json!({"id":"chatcmpl-p3","object":"chat.completion.chunk","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":12,"completion_tokens":8}});
    format!("data: {chunk}\n\ndata: {done}\n\ndata: [DONE]\n\n")
}

struct MockLlmState {
    requests: Mutex<Vec<Value>>,
    reply_text: Mutex<String>,
}

async fn spawn_mock_openai_server(
    reply_text: &str,
) -> (SocketAddr, Arc<MockLlmState>, tokio::task::JoinHandle<()>) {
    let state = Arc::new(MockLlmState {
        requests: Mutex::new(Vec::new()),
        reply_text: Mutex::new(reply_text.to_owned()),
    });
    let st = Arc::clone(&state);
    let app = Router::new().route(
        "/v1/chat/completions",
        post(move |Json(body): Json<Value>| {
            let st = Arc::clone(&st);
            async move {
                let model = body
                    .get("model")
                    .and_then(Value::as_str)
                    .unwrap_or("default")
                    .to_owned();
                st.requests.lock().expect("lock").push(body);
                let out = if model == "mock-fast" {
                    "rolling summary snapshot".to_owned()
                } else {
                    st.reply_text.lock().expect("lock").clone()
                };
                (
                    [(header::CONTENT_TYPE, "text/event-stream")],
                    openai_sse_reply(&out),
                )
                    .into_response()
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock llm");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        drop(axum::serve(listener, app).await);
    });
    (addr, state, handle)
}

fn base_config(data_dir: PathBuf, llm_addr: SocketAddr) -> SolenConfig {
    let mut cfg = SolenConfig::default();
    "127.0.0.1".clone_into(&mut cfg.server.bind_host);
    cfg.server.port = 0;
    cfg.storage.data_dir = data_dir;
    cfg.tools.reminders.enabled = false;
    cfg.providers = vec![ProviderEndpointConfig {
        id: "mock-openai".to_owned(),
        kind: ProviderProtocol::OpenAiCompatible,
        base_url: format!("http://{llm_addr}/v1"),
        default_model: "mock-default".to_owned(),
        api_key_ref: None,
        priority: 10,
        supports_vision: true,
        breaker_failure_threshold: 3,
        breaker_cooldown_secs: 30,
        timeout_ms: 10_000,
    }];
    cfg.models = BTreeMap::from([
        (
            "default".to_owned(),
            vec![ModelRouteCandidate {
                provider_id: "mock-openai".to_owned(),
                model: Some("mock-default".to_owned()),
            }],
        ),
        (
            "fast".to_owned(),
            vec![ModelRouteCandidate {
                provider_id: "mock-openai".to_owned(),
                model: Some("mock-fast".to_owned()),
            }],
        ),
        (
            "smart-override".to_owned(),
            vec![ModelRouteCandidate {
                provider_id: "mock-openai".to_owned(),
                model: Some("mock-smart".to_owned()),
            }],
        ),
    ]);
    cfg
}

async fn spawn_mock_onebot_http(
    expected_token: &'static str,
) -> (
    SocketAddr,
    Arc<Mutex<Vec<(String, Value)>>>,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let sent: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    let get_msg_calls = Arc::new(AtomicUsize::new(0));
    let sent_g = Arc::clone(&sent);
    let sent_p = Arc::clone(&sent);
    let gm = Arc::clone(&get_msg_calls);

    let app = Router::new()
        .route(
            "/send_group_msg",
            post(move |headers: HeaderMap, Json(body): Json<Value>| {
                let log = Arc::clone(&sent_g);
                async move {
                    let expected_hdr = format!("Bearer {expected_token}");
                    let got = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok());
                    if got != Some(expected_hdr.as_str()) {
                        return (StatusCode::UNAUTHORIZED, Json(json!({"retcode": 401})));
                    }
                    log.lock().expect("lock").push(("group".to_owned(), body));
                    (
                        StatusCode::OK,
                        Json(json!({"status":"ok","retcode":0,"data":{"message_id":4001}})),
                    )
                }
            }),
        )
        .route(
            "/send_private_msg",
            post(move |Json(body): Json<Value>| {
                let log = Arc::clone(&sent_p);
                async move {
                    log.lock().expect("lock").push(("private".to_owned(), body));
                    (
                        StatusCode::OK,
                        Json(json!({"status":"ok","retcode":0,"data":{"message_id":4002}})),
                    )
                }
            }),
        )
        .route(
            "/get_msg",
            post(move |Json(body): Json<Value>| {
                let count = Arc::clone(&gm);
                async move {
                    count.fetch_add(1, Ordering::AcqRel);
                    let id = body.get("message_id").and_then(Value::as_i64).unwrap_or(0);
                    Json(json!({"status":"ok","retcode":0,"data":{"message_id":id,"message":[{"type":"text","data":{"text":"original quoted question"}}]}}))
                }
            }),
        )
        .route(
            "/bad_envelope",
            post(|| async { Json(json!({"status":"ok","data":{}})) }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        drop(axum::serve(listener, app).await);
    });
    (addr, sent, get_msg_calls, handle)
}

async fn spawn_reconnecting_mock_napcat() -> (
    SocketAddr,
    Arc<AtomicUsize>,
    Arc<Mutex<Vec<Value>>>,
    tokio::task::JoinHandle<()>,
) {
    let attempts = Arc::new(AtomicUsize::new(0));
    let ws_outbound: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let att_clone = Arc::clone(&attempts);
    let out_clone = Arc::clone(&ws_outbound);

    let mock_napcat = Router::new().route(
        "/ws",
        get(move |ws: WebSocketUpgrade| {
            let att = Arc::clone(&att_clone);
            let out = Arc::clone(&out_clone);
            async move {
                ws.on_upgrade(move |mut socket| async move {
                    if att.fetch_add(1, Ordering::AcqRel) == 0 {
                        drop(socket.close().await);
                        return;
                    }
                    let dm = json!({
                        "post_type": "message",
                        "message_type": "private",
                        "self_id": 10000,
                        "user_id": 10009,
                        "message_id": 6001,
                        "sender": {"nickname": "DmUser"},
                        "message": "hello forward ws"
                    });
                    drop(socket.send(AxumWsMsg::Text(dm.to_string().into())).await);
                    while let Some(Ok(frame)) = socket.recv().await {
                        match frame {
                            AxumWsMsg::Text(txt) => {
                                if let Ok(val) = serde_json::from_str::<Value>(&txt) {
                                    let echo = val
                                        .get("echo")
                                        .and_then(Value::as_str)
                                        .unwrap_or_default()
                                        .to_owned();
                                    out.lock().expect("lock").push(val);
                                    let ack = json!({
                                        "echo": echo,
                                        "status": "ok",
                                        "retcode": 0,
                                        "data": {"message_id": 6002}
                                    });
                                    drop(
                                        socket.send(AxumWsMsg::Text(ack.to_string().into())).await,
                                    );
                                }
                            }
                            AxumWsMsg::Close(_) => break,
                            AxumWsMsg::Binary(_) | AxumWsMsg::Ping(_) | AxumWsMsg::Pong(_) => {}
                        }
                    }
                })
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        drop(axum::serve(listener, mock_napcat).await);
    });
    (addr, attempts, ws_outbound, handle)
}

async fn verify_assets_guard_and_unauth_ws(addr: SocketAddr) {
    let http_cli = reqwest::Client::new();
    let asset_res = http_cli
        .get(format!("http://{addr}/web/assets/missing.js"))
        .send()
        .await
        .expect("asset req");
    assert_eq!(asset_res.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        asset_res
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert!(
        tokio_tungstenite::connect_async(format!("ws://{addr}/channels/onebot/ws"))
            .await
            .is_err()
    );
    assert!(
        tokio_tungstenite::connect_async(format!(
            "ws://{addr}/channels/onebot/ws?access_token=wrong-token"
        ))
        .await
        .is_err()
    );
}

#[test]
fn config_example_toml_parses_and_validates_strictly() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("config.example.toml");
    let raw = std::fs::read_to_string(&path).expect("read config.example.toml");
    let cfg = load_config_from_str(
        Some(&raw),
        &EnvOverrides::default(),
        PortPolicy::RequireExplicitPort,
    )
    .expect("config.example.toml must validate");
    assert_eq!(cfg.engine.group_debounce_ms, 400);
    assert!(!cfg.engine.group_interjection_enabled);
    assert_eq!(cfg.engine.summary_trigger_messages, 24);
    assert_eq!(cfg.engine.inbound_dedup_ttl_secs, 86_400);
    assert!(!cfg.channels.onebot_v11.enabled);
}

async fn drive_reverse_ws_message_roundtrip(
    addr: SocketAddr,
    sent_http: &Arc<Mutex<Vec<(String, Value)>>>,
    onebot: &solen_channels::OneBotV11Channel,
) {
    let mut ws_req = format!("ws://{addr}/channels/onebot/ws")
        .into_client_request()
        .expect("ws req");
    ws_req.headers_mut().insert(
        header::AUTHORIZATION,
        "Bearer rev-ws-token-10001".parse().expect("auth header"),
    );
    let (mut ws_client, _resp) = tokio_tungstenite::connect_async(ws_req)
        .await
        .expect("authorized reverse ws");

    let heartbeat = json!({"post_type":"meta_event","meta_event_type":"heartbeat","self_id":10000,"interval":5000,"status":{"online":true}});
    ws_client
        .send(ClientWsMsg::Text(heartbeat.to_string().into()))
        .await
        .expect("send heartbeat");
    tokio::time::sleep(Duration::from_millis(50)).await;
    let ready_res = reqwest::Client::new()
        .get(format!("http://{addr}/readyz"))
        .send()
        .await
        .expect("readyz");
    assert_eq!(ready_res.status(), StatusCode::OK);

    let msg_event = json!({"post_type":"message","message_type":"group","self_id":10000,"group_id":10001,"user_id":10002,"message_id":5501,"sender":{"nickname":"MemberA"},
        "message":[{"type":"reply","data":{"id":"5500"}},{"type":"at","data":{"qq":"10000"}},{"type":"text","data":{"text":" explain this"}},
        {"type":"image","data":{"url":"http://169.254.169.254/latest/meta-data/"}}]});
    let self_echo = json!({"post_type":"message","message_type":"group","self_id":10000,"group_id":10001,"user_id":10000,"message_id":5502,"message":"self echo"});
    for payload in [&msg_event, &msg_event, &self_echo] {
        ws_client
            .send(ClientWsMsg::Text(payload.to_string().into()))
            .await
            .expect("send ws event");
    }

    tokio::time::timeout(Duration::from_secs(5), async {
        while sent_http.lock().expect("lock").len() < 2
            || onebot.metrics_snapshot().dropped_self_echo < 1
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("expected chunked outbound response and self-echo drop");
}

#[tokio::test]
async fn e2e_onebot_reverse_ws_auth_quote_ssrf_chunking_dedup_self_loop_and_assets_guard() {
    let tmp = TempDir::new().expect("tempdir");
    let long_fence_reply = "Answer:\n```rust\nfn step_one() { println!(\"1\"); }\nfn step_two() { println!(\"2\"); }\nfn step_three() { println!(\"3\"); }\nfn step_four() { println!(\"4\"); }\n```";
    let (llm_addr, llm_state, llm_srv) = spawn_mock_openai_server(long_fence_reply).await;
    let (ob_http_addr, sent_http, get_msg_calls, ob_http_srv) =
        spawn_mock_onebot_http("rev-ws-token-10001").await;

    let mut cfg = base_config(tmp.path().to_path_buf(), llm_addr);
    cfg.engine.group_debounce_ms = 0;
    cfg.channels.onebot_v11 = OneBotV11Config {
        enabled: true,
        mode: OneBotConnectionMode::ReverseWs,
        http_api_url: Some(format!("http://{ob_http_addr}")),
        access_token_ref: Some("onebot_access_token".to_owned()),
        self_id: Some("10000".to_owned()),
        max_outbound_chars: 100,
        ..OneBotV11Config::default()
    };

    let clock = Arc::new(VirtualClock::new(1_700_000_000));
    let server = prepare_server_with_storage_options(&cfg, clock, test_storage_options())
        .await
        .expect("prepare server");
    server
        .storage()
        .put(
            "onebot_access_token",
            &SecretValue::new("rev-ws-token-10001"),
            1_700_000_000,
        )
        .await
        .expect("put token");
    server
        .storage()
        .upsert_rule(&AccessRule {
            scope_key: "group:10001".to_owned(),
            principal_id: "*".to_owned(),
            role: PrincipalRole::Member,
            direct_allowlisted: false,
            allowed_tools: Vec::new(),
            updated_unix: 1_700_000_000,
        })
        .await
        .expect("seed rule");

    let addr = server.local_addr();
    let shutdown = server.shutdown_token();
    let onebot = Arc::clone(server.onebot_channel().expect("onebot enabled"));
    let engine = server.engine().clone();
    let run_handle = tokio::spawn(async move { server.run().await });

    verify_assets_guard_and_unauth_ws(addr).await;
    drive_reverse_ws_message_roundtrip(addr, &sent_http, &onebot).await;

    assert_eq!(llm_state.requests.lock().expect("lock").len(), 1);
    assert!(get_msg_calls.load(Ordering::Acquire) >= 1);
    let llm_payload = llm_state
        .requests
        .lock()
        .expect("lock")
        .first()
        .expect("first llm req")
        .to_string();
    assert!(llm_payload.contains("original quoted question"));
    assert!(llm_payload.contains("blocked_by_ssrf_policy"));

    // Non-mention group message is suppressed with zero reply and zero added LLM requests.
    let ambient = InboundMessage {
        channel: ChannelKind::QqPrivate,
        conversation_key: ConversationKey::parse("group:10001").expect("group key"),
        event_id: "onebot:msg:5999".to_owned(),
        platform_msg_id: Some("5999".to_owned()),
        sender_id: "10002".to_owned(),
        sender_name: "MemberB".to_owned(),
        visibility: ChatVisibility::Group,
        mentions_bot: false,
        blocks: vec![ContentBlock::Text {
            text: "ambient-no-mention-10001".to_owned(),
        }],
        model_alias: None,
    };
    let ambient_outcome = engine
        .handle_message(ambient, None, None)
        .await
        .expect("ambient turn");
    assert_eq!(
        ambient_outcome,
        TurnOutcome::Suppressed(PacingDecision::SuppressedPacing)
    );
    assert_eq!(
        llm_state.requests.lock().expect("lock").len(),
        1,
        "non-mention group message must add zero LLM requests"
    );
    assert_eq!(
        sent_http.lock().expect("lock").len(),
        2,
        "non-mention group message must not produce outbound replies"
    );
    let envelope_err = onebot
        .call_action("bad_envelope", json!({}))
        .await
        .expect_err("missing retcode envelope must fail closed");
    assert_eq!(envelope_err.kind(), ErrorKind::Permanent);

    shutdown.cancel();
    run_handle.await.expect("join").expect("clean shutdown");
    llm_srv.abort();
    ob_http_srv.abort();
}

#[tokio::test]
async fn e2e_onebot_forward_ws_reconnect_and_private_reply() {
    let tmp = TempDir::new().expect("tempdir");
    let (llm_addr, _llm_state, llm_srv) = spawn_mock_openai_server("dm-reply-ok").await;
    let (ws_addr, attempts, ws_outbound, napcat_srv) = spawn_reconnecting_mock_napcat().await;

    let mut cfg = base_config(tmp.path().to_path_buf(), llm_addr);
    cfg.channels.onebot_v11 = OneBotV11Config {
        enabled: true,
        mode: OneBotConnectionMode::ForwardWs,
        ws_url: Some(format!("ws://{ws_addr}/ws")),
        reconnect_initial_ms: 50,
        reconnect_max_ms: 150,
        heartbeat_timeout_secs: 10,
        ..OneBotV11Config::default()
    };

    let clock = Arc::new(VirtualClock::new(1_700_000_000));
    let server = prepare_server_with_storage_options(&cfg, clock, test_storage_options())
        .await
        .expect("prepare server");
    server
        .storage()
        .upsert_rule(&AccessRule {
            scope_key: "dm:10009".to_owned(),
            principal_id: "10009".to_owned(),
            role: PrincipalRole::Owner,
            direct_allowlisted: true,
            allowed_tools: Vec::new(),
            updated_unix: 1_700_000_000,
        })
        .await
        .expect("seed dm rule");

    let shutdown = server.shutdown_token();
    let run_handle = tokio::spawn(async move { server.run().await });

    tokio::time::timeout(Duration::from_secs(5), async {
        while ws_outbound.lock().expect("lock").is_empty() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("forward ws should reconnect and deliver private reply over ws");

    assert!(attempts.load(Ordering::Acquire) >= 2);
    let sent = ws_outbound.lock().expect("lock").clone();
    assert_eq!(
        sent.first()
            .and_then(|v| v.get("action"))
            .and_then(Value::as_str),
        Some("send_private_msg")
    );

    shutdown.cancel();
    run_handle.await.expect("join").expect("clean shutdown");
    napcat_srv.abort();
    llm_srv.abort();
}

async fn seed_official_vs_private_fixtures(
    storage: &SolenStorage,
    priv_key: &ConversationKey,
    off_key: &ConversationKey,
) {
    storage
        .upsert_rule(&AccessRule {
            scope_key: "*".to_owned(),
            principal_id: "*".to_owned(),
            role: PrincipalRole::Owner,
            direct_allowlisted: true,
            allowed_tools: Vec::new(),
            updated_unix: 1,
        })
        .await
        .expect("seed wildcard");
    for (key, kind, summary, fact) in [
        (
            priv_key,
            ChannelKind::QqPrivate,
            "PRIVATE_SECRET_SUMMARY_TOKEN",
            "PRIVATE_ONLY_FACT alpha coffee",
        ),
        (
            off_key,
            ChannelKind::QqOfficial,
            "OFFICIAL_PUBLIC_SUMMARY_TOKEN",
            "OFFICIAL_ONLY_FACT alpha coffee",
        ),
    ] {
        storage
            .upsert(&ConversationRecord {
                conversation_key: key.clone(),
                channel_kind: kind,
                title_masked: kind.as_str().to_owned(),
                persona_id: None,
                model_override: None,
                pacing_json: None,
                muted: false,
                last_active_unix: 1,
            })
            .await
            .expect("upsert conv");
        storage
            .upsert_summary(&ConversationSummary {
                conversation_key: key.clone(),
                summary_text: summary.to_owned(),
                covered_until_msg_id: 1,
                updated_unix: 1,
            })
            .await
            .expect("upsert summary");
        let write = storage
            .write_fact(&MemoryFact {
                id: 0,
                scope_key: key.clone(),
                subject_id: Some("u1".to_owned()),
                category: "note".to_owned(),
                content: fact.to_owned(),
                updated_unix: 1,
            })
            .await;
        if key.is_official() {
            assert_eq!(
                write.expect_err("official write").kind(),
                ErrorKind::PolicyDenied
            );
        } else {
            write.expect("write private fact");
        }
    }
}

async fn assert_fts5_and_dedup_isolation(
    storage: &SolenStorage,
    priv_key: &ConversationKey,
    off_key: &ConversationKey,
) {
    let off_facts = storage
        .search_facts(off_key, "coffee", 10)
        .await
        .expect_err("official recall forbidden");
    let priv_facts = storage
        .search_facts(priv_key, "coffee", 10)
        .await
        .expect("priv facts");
    assert_eq!(off_facts.kind(), ErrorKind::PolicyDenied);
    assert_eq!(priv_facts.len(), 1);
    assert!(
        priv_facts
            .first()
            .is_some_and(|f| f.content.contains("PRIVATE_ONLY_FACT"))
    );
    assert_eq!(
        storage
            .record_if_new(ChannelKind::QqPrivate, "shared-evt", 100)
            .await
            .expect("priv dedup"),
        DedupStatus::Fresh
    );
    assert_eq!(
        storage
            .record_if_new(ChannelKind::QqOfficial, "shared-evt", 100)
            .await
            .expect("off dedup"),
        DedupStatus::Fresh
    );
}

#[tokio::test]
async fn e2e_official_domain_isolation_across_fts5_summaries_pacing_dedup_and_rbac() {
    let tmp = TempDir::new().expect("tempdir");
    let (llm_addr, llm_state, llm_srv) = spawn_mock_openai_server("isolated-ok").await;

    let mut cfg = base_config(tmp.path().to_path_buf(), llm_addr);
    cfg.engine.group_debounce_ms = 0;
    cfg.engine.group_interjection_enabled = true;
    cfg.engine.group_interjection_probability = 20;

    let clock = Arc::new(VirtualClock::new(1_700_100_000));
    let server = prepare_server_with_storage_options(&cfg, clock, test_storage_options())
        .await
        .expect("prepare");
    let storage = server.storage().clone();
    let priv_key = ConversationKey::parse("group:10001").expect("priv");
    let off_key = ConversationKey::parse("official:group:10001").expect("off");
    seed_official_vs_private_fixtures(&storage, &priv_key, &off_key).await;

    let official_msg = |event_id: &str, mentions_bot: bool| InboundMessage {
        channel: ChannelKind::QqOfficial,
        conversation_key: off_key.clone(),
        event_id: event_id.to_owned(),
        platform_msg_id: None,
        sender_id: "u2".to_owned(),
        sender_name: "U2".to_owned(),
        visibility: ChatVisibility::Group,
        mentions_bot,
        blocks: vec![ContentBlock::Text {
            text: "alpha coffee".to_owned(),
        }],
        model_alias: None,
    };

    let denied = server
        .engine()
        .handle_message(official_msg("iso-1", true), None, None)
        .await
        .expect_err("private wildcard must never authorize official:");
    assert_eq!(denied.kind(), ErrorKind::PolicyDenied);

    storage
        .upsert_rule(&AccessRule {
            scope_key: "official:group:10001".to_owned(),
            principal_id: "*".to_owned(),
            role: PrincipalRole::Owner,
            direct_allowlisted: true,
            allowed_tools: Vec::new(),
            updated_unix: 2,
        })
        .await
        .expect("seed official rule");
    let ambient = server
        .engine()
        .handle_message(official_msg("iso-ambient", false), None, None)
        .await
        .expect("ambient returns suppressed");
    assert_eq!(
        ambient,
        TurnOutcome::Suppressed(PacingDecision::SuppressedPacing)
    );

    assert_fts5_and_dedup_isolation(&storage, &priv_key, &off_key).await;
    assert!(
        server
            .channel_router()
            .send_routed(&OutboundMessage {
                conversation_key: off_key,
                reply_to_message_id: None,
                blocks: vec![ContentBlock::Text {
                    text: "blocked".to_owned(),
                }],
            })
            .await
            .is_err()
    );
    assert!(llm_state.requests.lock().expect("lock").is_empty());

    let shutdown = server.shutdown_token();
    let run_handle = tokio::spawn(async move { server.run().await });
    shutdown.cancel();
    run_handle.await.expect("join").expect("clean shutdown");
    llm_srv.abort();
}

async fn run_muted_check(storage: &SolenStorage, engine: &EngineRuntime) {
    let muted_key = ConversationKey::parse("local:muted-grp").expect("muted");
    storage
        .upsert(&ConversationRecord {
            conversation_key: muted_key.clone(),
            channel_kind: ChannelKind::Local,
            title_masked: "muted".to_owned(),
            persona_id: None,
            model_override: None,
            pacing_json: None,
            muted: true,
            last_active_unix: 1_700_200_000,
        })
        .await
        .expect("upsert muted");
    let muted_out = engine
        .handle_message(
            InboundMessage {
                channel: ChannelKind::Local,
                conversation_key: muted_key,
                event_id: "muted-1".to_owned(),
                platform_msg_id: None,
                sender_id: "u1".to_owned(),
                sender_name: "U1".to_owned(),
                visibility: ChatVisibility::Group,
                mentions_bot: true,
                blocks: vec![ContentBlock::Text {
                    text: "ping muted".to_owned(),
                }],
                model_alias: None,
            },
            None,
            None,
        )
        .await
        .expect("muted turn");
    assert_eq!(
        muted_out,
        TurnOutcome::Suppressed(PacingDecision::SuppressedMuted)
    );
}

async fn run_burst_override_check(
    storage: &SolenStorage,
    engine: &EngineRuntime,
    llm_state: &Arc<MockLlmState>,
) {
    let burst_key = ConversationKey::parse("local:burst-grp").expect("burst");
    storage
        .upsert(&ConversationRecord {
            conversation_key: burst_key.clone(),
            channel_kind: ChannelKind::Local,
            title_masked: "burst".to_owned(),
            persona_id: Some("terse-analyst".to_owned()),
            model_override: Some("smart-override".to_owned()),
            pacing_json: Some(r#"{"debounce_ms":80,"debounce_max_messages":3}"#.to_owned()),
            muted: false,
            last_active_unix: 1_700_200_000,
        })
        .await
        .expect("upsert burst");

    let mut burst_rxs = Vec::new();
    for idx in 1..=3_u32 {
        let rx = engine
            .submit(
                InboundMessage {
                    channel: ChannelKind::Local,
                    conversation_key: burst_key.clone(),
                    event_id: format!("burst-{idx}"),
                    platform_msg_id: Some(format!("bm-{idx}")),
                    sender_id: "u1".to_owned(),
                    sender_name: "Alice".to_owned(),
                    visibility: ChatVisibility::Group,
                    mentions_bot: idx == 1,
                    blocks: vec![ContentBlock::Text {
                        text: format!("burst line {idx}"),
                    }],
                    model_alias: None,
                },
                None,
                None,
            )
            .await
            .expect("submit burst");
        burst_rxs.push(rx);
    }
    for rx in burst_rxs {
        assert!(matches!(
            rx.await.expect("rx"),
            Ok(TurnOutcome::Replied { .. })
        ));
    }
    let reqs = llm_state.requests.lock().expect("lock");
    assert_eq!(
        reqs.len(),
        1,
        "3 rapid group messages must coalesce into 1 LLM call"
    );
    let first_req = reqs.first().expect("first req");
    assert_eq!(
        first_req.get("model").and_then(Value::as_str),
        Some("mock-smart")
    );
    assert!(first_req.to_string().contains("terse-analyst"));
}

#[tokio::test]
async fn e2e_group_debounce_mute_rolling_summary_dedup_pruner_and_stability_stress() {
    let tmp = TempDir::new().expect("tempdir");
    let (llm_addr, llm_state, llm_srv) = spawn_mock_openai_server("stress-ok").await;

    let mut cfg = base_config(tmp.path().to_path_buf(), llm_addr);
    cfg.engine.summary_trigger_messages = 4;
    cfg.engine.summary_max_concurrency = 2;
    cfg.engine.group_debounce_ms = 60;
    cfg.engine.group_debounce_max_messages = 4;
    cfg.engine.actor_idle_evict_secs = 10;
    cfg.engine.inbound_dedup_ttl_secs = 60;
    cfg.engine.inbound_dedup_prune_interval_secs = 60;

    let clock = Arc::new(VirtualClock::new(1_700_200_000));
    let server = prepare_server_with_storage_options(
        &cfg,
        Arc::clone(&clock) as Arc<dyn TimeSource>,
        test_storage_options(),
    )
    .await
    .expect("prepare");
    let storage = server.storage().clone();

    run_muted_check(&storage, server.engine()).await;
    run_burst_override_check(&storage, server.engine(), &llm_state).await;

    // High-frequency cross-conversation stress (16 conversations x 6 turns = 96 turns).
    let mut stress_handles = Vec::new();
    for conv_idx in 0..16_u32 {
        let eng = server.engine().clone();
        let ch = server.local_channel().clone();
        stress_handles.push(tokio::spawn(async move {
            for turn in 0..6_u32 {
                let inbound = ch
                    .build_inbound(
                        &format!("stress-{conv_idx}"),
                        &format!("u-{conv_idx}"),
                        "StressUser",
                        format!("conv {conv_idx} turn {turn}"),
                        None,
                    )
                    .expect("inbound");
                let out = eng
                    .handle_message(inbound, None, None)
                    .await
                    .expect("stress turn ok");
                assert!(matches!(out, TurnOutcome::Replied { .. }));
            }
        }));
    }
    for h in stress_handles {
        h.await.expect("stress task join");
    }

    let sample_key = ConversationKey::parse("local:stress-0").expect("k");
    tokio::time::timeout(Duration::from_secs(5), async {
        while storage
            .get_summary(&sample_key)
            .await
            .expect("get summary")
            .is_none()
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("rolling summary generated for stress conversation");
    assert!(
        storage
            .search_facts(&sample_key, "stress", 10)
            .await
            .expect("facts")
            .is_empty(),
        "rolling summaries must never silently pollute memory_facts"
    );

    clock.advance(120);
    let reaped = server.engine().reap_idle_actors().await;
    assert!(reaped >= 16, "expected >= 16 reaped actors, got {reaped}");
    assert_eq!(server.engine().active_actor_count(), 0);
    let pruned = server
        .engine()
        .prune_expired_dedup(60)
        .await
        .expect("prune dedup");
    assert!(
        pruned >= 96,
        "expected >= 96 pruned dedup rows, got {pruned}"
    );

    let shutdown = server.shutdown_token();
    let run_handle = tokio::spawn(async move { server.run().await });
    shutdown.cancel();
    run_handle.await.expect("join").expect("clean shutdown");
    llm_srv.abort();
}

fn local_trigger(scope: &str, id: &str) -> InboundMessage {
    InboundMessage {
        channel: ChannelKind::Local,
        conversation_key: ConversationKey::parse(scope).expect("key"),
        event_id: id.to_owned(),
        platform_msg_id: None,
        sender_id: "u1".to_owned(),
        sender_name: "U1".to_owned(),
        visibility: ChatVisibility::Group,
        mentions_bot: true,
        blocks: vec![ContentBlock::Text {
            text: "ping".to_owned(),
        }],
        model_alias: None,
    }
}

async fn replay_fixture(
    dir: &TempDir,
) -> (SolenConfig, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    let app = Router::new().route("/v1/chat/completions", post(move |Json(body): Json<Value>| {
        counter.fetch_add(1, Ordering::AcqRel);
        async move {
            let response = if body.get("messages").and_then(Value::as_array).and_then(|m| m.last()).and_then(|m| m.get("role")).and_then(Value::as_str) == Some("tool") {
                openai_sse_reply("done")
            } else {
                let call = json!({"choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{
                    "index":0,"id":"call-1","type":"function","function":{"name":"memory_write","arguments":"{\"content\":\"synthetic replay proof\"}"}
                }]},"finish_reason":"tool_calls"}]});
                format!("data: {call}\n\ndata: [DONE]\n\n")
            };
            ([(header::CONTENT_TYPE, "text/event-stream")], response)
        }
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let mut cfg = base_config(
        dir.path().to_path_buf(),
        listener.local_addr().expect("addr"),
    );
    let mock = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    cfg.engine.inbound_dedup_ttl_secs = 60;
    cfg.engine.inbound_dedup_prune_interval_secs = 1;
    (cfg, calls, mock)
}

#[tokio::test]
async fn platform_replay_after_periodic_prune_has_no_second_side_effect() {
    let dir = TempDir::new().expect("tempdir");
    let (cfg, calls, mock) = replay_fixture(&dir).await;
    let clock = Arc::new(VirtualClock::new(1000));
    let server = prepare_server_with_storage_options(&cfg, clock.clone(), test_storage_options())
        .await
        .expect("prepare");
    let mut msg = local_trigger("local:replay", "10001");
    msg.visibility = ChatVisibility::Direct;
    msg.platform_msg_id = Some(msg.event_id.clone());
    let key = &msg.conversation_key;
    let storage = server.storage();
    storage
        .upsert_rule(&AccessRule {
            scope_key: key.as_str().to_owned(),
            principal_id: msg.sender_id.clone(),
            role: PrincipalRole::Owner,
            direct_allowlisted: true,
            allowed_tools: vec!["memory_write".to_owned()],
            updated_unix: 1000,
        })
        .await
        .expect("allow tool");
    let engine = server.engine();
    assert!(matches!(
        engine
            .handle_message(msg.clone(), None, None)
            .await
            .expect("first"),
        TurnOutcome::Replied { .. }
    ));
    let history = storage.recent_messages(key, 10).await.expect("history");
    assert_eq!(history.len(), 2);
    assert!(history.last().is_some_and(|row| row.is_self));
    assert_eq!(calls.load(Ordering::Acquire), 2);
    assert_eq!(
        storage
            .search_facts(key, "synthetic", 10)
            .await
            .expect("fact")
            .len(),
        1
    );
    // A same-age sentinel observes the real timer without manually pruning the test event.
    assert_eq!(
        storage
            .record_if_new(msg.channel, "sentinel", 1000)
            .await
            .expect("seed"),
        DedupStatus::Fresh
    );
    clock.advance(60);
    assert_eq!(
        engine.handle_message(msg.clone(), None, None).await,
        Ok(TurnOutcome::Duplicate)
    );
    clock.advance(1);
    tokio::time::timeout(Duration::from_secs(5), async {
        while storage
            .record_if_new(msg.channel, "sentinel", 1061)
            .await
            .expect("observe")
            == DedupStatus::Duplicate
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("periodic prune");
    let replay = engine.handle_message(msg.clone(), None, None).await;
    let facts = storage
        .search_facts(key, "synthetic", 10)
        .await
        .expect("facts");
    let delivered = server.local_channel().delivered_messages();
    let after = storage.recent_messages(key, 10).await.expect("after");
    assert_eq!(
        (
            calls.load(Ordering::Acquire),
            facts.len(),
            delivered.len(),
            after.len()
        ),
        (2, 1, 1, 2),
        "{replay:?}"
    );
    assert_eq!(after, history);
    assert_eq!(replay, Ok(TurnOutcome::Duplicate));
    assert_eq!(
        engine.handle_message(msg, None, None).await,
        Ok(TurnOutcome::Duplicate)
    );
    server.shutdown_token().cancel();
    server.run().await.expect("close");
    mock.abort();
    drop(mock.await);
}

#[tokio::test]
async fn platform_replay_is_scoped_and_filtered_from_mixed_bursts() {
    let dir = TempDir::new().expect("tempdir");
    let (addr, state, mock) = spawn_mock_openai_server("ok").await;
    let mut cfg = base_config(dir.path().to_path_buf(), addr);
    cfg.engine.inbound_dedup_ttl_secs = 91;
    cfg.engine.inbound_dedup_prune_interval_secs = 300;
    cfg.engine.group_debounce_ms = 100;
    cfg.engine.recent_window_messages = 1;
    let clock = Arc::new(VirtualClock::new(1000));
    let server = prepare_server_with_storage_options(&cfg, clock.clone(), test_storage_options())
        .await
        .expect("open");
    let engine = server.engine();
    let mut first = local_trigger("local:burst", "10001");
    first.platform_msg_id = Some(first.event_id.clone());
    assert!(matches!(
        engine
            .handle_message(first.clone(), None, None)
            .await
            .expect("first"),
        TurnOutcome::Replied { .. }
    ));
    clock.advance(91);
    assert_eq!(engine.prune_expired_dedup(91).await.expect("boundary"), 0);
    clock.advance(1);
    assert_eq!(engine.prune_expired_dedup(91).await.expect("expired"), 1);
    let mut fresh = local_trigger("local:burst", "10002");
    fresh.platform_msg_id = Some(fresh.event_id.clone());
    let mut alias = fresh.clone();
    alias.event_id = "10003".to_owned();
    let replay = engine
        .submit(first.clone(), None, None)
        .await
        .expect("replay");
    let accepted = engine.submit(fresh, None, None).await.expect("new");
    let duplicate = engine.submit(alias, None, None).await.expect("alias");
    assert_eq!(replay.await.expect("rx"), Ok(TurnOutcome::Duplicate));
    assert!(matches!(
        accepted.await.expect("rx"),
        Ok(TurnOutcome::Replied { .. })
    ));
    assert_eq!(duplicate.await.expect("rx"), Ok(TurnOutcome::Duplicate));
    assert_eq!(
        server
            .storage()
            .recent_messages(&first.conversation_key, 10)
            .await
            .expect("history")
            .len(),
        4
    );
    let mut other = local_trigger("local:other", "10004");
    other.platform_msg_id = first.platform_msg_id;
    assert!(matches!(
        engine
            .handle_message(other, None, None)
            .await
            .expect("other scope"),
        TurnOutcome::Replied { .. }
    ));
    assert_eq!(state.requests.lock().expect("requests").len(), 3);
    assert_eq!(server.local_channel().delivered_messages().len(), 3);
    server.shutdown_token().cancel();
    server.run().await.expect("close");
    mock.abort();
    drop(mock.await);
}

#[tokio::test]
async fn shutdown_releases_debounced_and_queued_events_across_sqlite_reopen() {
    let tmp = TempDir::new().expect("tempdir");
    let (addr, state, mock) = spawn_mock_openai_server("ok").await;
    let mut cfg = base_config(tmp.path().to_path_buf(), addr);
    cfg.engine.group_debounce_ms = 5000;
    cfg.engine.shutdown_grace_secs = 1;
    let mut done = local_trigger("local:a", "done");
    done.visibility = ChatVisibility::Direct;
    let pending = local_trigger("local:z", "pending");
    let mut queued = local_trigger("local:z", "queued");
    queued.visibility = ChatVisibility::Direct;
    let server = prepare_server_with_storage_options(
        &cfg,
        Arc::new(VirtualClock::new(1000)),
        test_storage_options(),
    )
    .await
    .expect("open");
    assert!(matches!(
        server
            .engine()
            .handle_message(done.clone(), None, None)
            .await
            .expect("first"),
        TurnOutcome::Replied { .. }
    ));
    let rx = server
        .engine()
        .submit(pending.clone(), None, None)
        .await
        .expect("group");
    let next = server
        .engine()
        .submit(queued.clone(), None, None)
        .await
        .expect("queue");
    tokio::time::sleep(Duration::from_millis(100)).await;
    server.shutdown_token().cancel();
    server.run().await.expect("join both actors");
    for result in [rx, next] {
        assert_eq!(
            result.await.expect("receive").expect("cancel"),
            TurnOutcome::Cancelled
        );
    }
    cfg.engine.group_debounce_ms = 0;
    let reopened = prepare_server_with_storage_options(
        &cfg,
        Arc::new(VirtualClock::new(1002)),
        test_storage_options(),
    )
    .await
    .expect("reopen");
    assert_eq!(
        reopened
            .engine()
            .handle_message(done, None, None)
            .await
            .expect("completed"),
        TurnOutcome::Duplicate
    );
    for msg in [pending, queued] {
        assert!(matches!(
            reopened
                .engine()
                .handle_message(msg.clone(), None, None)
                .await
                .expect("retry"),
            TurnOutcome::Replied { .. }
        ));
        assert_eq!(
            reopened
                .engine()
                .handle_message(msg, None, None)
                .await
                .expect("duplicate"),
            TurnOutcome::Duplicate
        );
    }
    assert_eq!(state.requests.lock().expect("requests").len(), 3);
    reopened.shutdown_token().cancel();
    reopened.run().await.expect("close");
    mock.abort();
    drop(mock.await);
}

#[tokio::test]
async fn mute_inside_debounce_suppresses_current_and_next_turn() {
    use solen_core::ports::{BotControlPort as _, MuteState};
    let tmp = TempDir::new().expect("tempdir");
    let (addr, state, mock) = spawn_mock_openai_server("ok").await;
    let mut cfg = base_config(tmp.path().to_path_buf(), addr);
    cfg.engine.group_debounce_ms = 500;
    let server = prepare_server_with_storage_options(
        &cfg,
        Arc::new(VirtualClock::new(1000)),
        test_storage_options(),
    )
    .await
    .expect("open");
    let first = local_trigger("local:mute", "first");
    let key = first.conversation_key.clone();
    server
        .storage()
        .touch(&key, ChannelKind::Local, "scope".to_owned(), 1000)
        .await
        .expect("create");
    let rx = server
        .engine()
        .submit(first, None, None)
        .await
        .expect("submit");
    tokio::time::sleep(Duration::from_millis(100)).await;
    server
        .engine()
        .set_conversation_muted(&key, MuteState::Muted)
        .await
        .expect("mute");
    let suppressed = TurnOutcome::Suppressed(PacingDecision::SuppressedMuted);
    assert_eq!(rx.await.expect("receive").expect("first"), suppressed);
    assert!(
        server
            .storage()
            .get(&key)
            .await
            .expect("read")
            .expect("record")
            .muted
    );
    assert_eq!(
        server
            .engine()
            .handle_message(local_trigger("local:mute", "next"), None, None)
            .await
            .expect("next"),
        suppressed
    );
    assert!(state.requests.lock().expect("requests").is_empty());
    assert!(
        server
            .storage()
            .recent_messages(&key, 10)
            .await
            .expect("messages")
            .is_empty()
    );
    server.shutdown_token().cancel();
    server.run().await.expect("close");
    mock.abort();
    drop(mock.await);
}

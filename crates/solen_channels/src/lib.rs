//! Layer 1 messaging channel adapters (`Local`, `OneBot` v11 production adapter, SSRF-guarded
//! on-demand image fetcher, Markdown-safe chunker, unified [`ChannelRouter`], and reserved
//! `QQ Official` slot and Feishu protocol core).
//!
//! Workbench channel (`workspace:owner`) is retired per RFC 0002.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::unimplemented,
        clippy::todo
    )
)]

pub mod chunking;
pub mod endpoint_policy;
pub mod feishu;
pub mod local_ipc;
pub use feishu::{FeishuChannel, FeishuDeps};
pub mod qq_official;
pub use qq_official::{QqOfficialChannel, QqOfficialDeps};
mod token_cache;

use aster_forge_utils::time::TimeSource;

#[expect(
    clippy::disallowed_methods,
    reason = "Layer 1 reads its injected clock without a database dependency"
)]
fn read_now_unix(source: &dyn TimeSource) -> i64 {
    source.now().timestamp()
}

async fn cancelled(cancel: Option<&dyn solen_core::ports::CancelTokenPort>) {
    if let Some(token) = cancel {
        token.cancelled().await;
    } else {
        std::future::pending::<()>().await;
    }
}

pub mod media;
pub mod onebot;
pub mod router;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use solen_core::channel::{ChannelKind, ConversationKey, ConversationKeyError};
use solen_core::content::ContentBlock;
use solen_core::error::SolenError;
use solen_core::policy::ChatVisibility;
use solen_core::ports::{
    BoxFuture, ChannelOutboundPort, InboundMessage, OutboundMessage, ReadinessProbe,
};
use uuid::Uuid;

pub use chunking::{MIN_CHUNK_CHARS, split_markdown_safe};
pub use media::{
    ImageDnsResolver, ImageFetchError, ImageFetchPort, ImageFetcher, TokioImageDnsResolver,
};
pub use onebot::{
    OneBotChannelDeps, OneBotMetricsSnapshot, OneBotV11Channel, compute_jittered_backoff,
    constant_time_token_eq,
};
pub use router::{ChannelRouter, ReservedWebhookSlot};

/// Static descriptor for a registered platform channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelDescriptor {
    /// Channel trust boundary classification.
    pub kind: ChannelKind,
    /// Human-readable adapter label.
    pub label: &'static str,
}

/// Registry of enabled channel adapters (`Local` in Phase 1; `OneBot` v11 first in Phase 3a).
#[derive(Debug, Clone, Default)]
pub struct ChannelRegistry {
    channels: Vec<ChannelDescriptor>,
}

impl ChannelRegistry {
    /// Creates a baseline registry containing the synthetic local channel.
    #[must_use]
    pub fn baseline() -> Self {
        Self {
            channels: vec![ChannelDescriptor {
                kind: ChannelKind::Local,
                label: "Synthetic Local Channel",
            }],
        }
    }

    /// Returns registered channel descriptors.
    #[must_use]
    pub fn descriptors(&self) -> &[ChannelDescriptor] {
        &self.channels
    }
}

impl ReadinessProbe for ChannelRegistry {
    fn component_name(&self) -> &'static str {
        "channels"
    }

    fn is_ready(&self) -> bool {
        !self.channels.is_empty()
    }
}

/// Bounded retention for [`LocalChannel`] delivered-message history.
const MAX_LOCAL_DELIVERED_HISTORY: usize = 1_024;

/// In-process local channel adapter powering `solen chat` and end-to-end integration tests.
#[derive(Clone)]
pub struct LocalChannel {
    instance_id: String,
    delivered: Arc<Mutex<Vec<OutboundMessage>>>,
    seq: Arc<AtomicU64>,
}

impl Default for LocalChannel {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for LocalChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.delivered.lock().map_or(0, |v| v.len());
        f.debug_struct("LocalChannel")
            .field("instance_id", &self.instance_id)
            .field("delivered_count", &count)
            .finish_non_exhaustive()
    }
}

/// Generates a per-instance namespace for local events without an explicit request ID.
#[must_use]
pub fn new_local_instance_id() -> String {
    Uuid::new_v4().simple().to_string()
}

impl LocalChannel {
    /// Creates a fresh [`LocalChannel`] adapter with a unique per-instance ID prefix so repeated
    /// CLI runs never collide in persistent `inbound_dedup` or `messages.platform_msg_id`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            instance_id: new_local_instance_id(),
            delivered: Arc::new(Mutex::new(Vec::new())),
            seq: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Builds a normalized [`InboundMessage`] targeting `local:<session_id>`.
    ///
    /// # Errors
    /// Returns [`ConversationKeyError`] when `session_id` produces an invalid conversation key.
    pub fn build_inbound(
        &self,
        session_id: &str,
        sender_id: &str,
        sender_name: &str,
        text: impl Into<String>,
        model_alias: Option<String>,
    ) -> Result<InboundMessage, ConversationKeyError> {
        let trimmed = session_id.trim();
        let raw_key = if trimmed.starts_with("local:") {
            trimmed.to_owned()
        } else {
            format!("local:{trimmed}")
        };
        let conversation_key = ConversationKey::parse(raw_key)?;
        let id = self.seq.fetch_add(1, Ordering::AcqRel);
        let prefix = &self.instance_id;
        Ok(InboundMessage {
            channel: ChannelKind::Local,
            conversation_key,
            event_id: format!("local-evt-{prefix}-{id}"),
            platform_msg_id: Some(format!("local-in-{prefix}-{id}")),
            sender_id: sender_id.to_owned(),
            sender_name: sender_name.to_owned(),
            visibility: ChatVisibility::Direct,
            mentions_bot: true,
            blocks: vec![ContentBlock::Text { text: text.into() }],
            model_alias,
        })
    }

    /// Returns a snapshot of all outbound messages delivered through this channel.
    #[must_use]
    pub fn delivered_messages(&self) -> Vec<OutboundMessage> {
        self.delivered
            .lock()
            .map_or_else(|_| Vec::new(), |guard| guard.clone())
    }

    /// Drains and returns all delivered outbound messages.
    #[must_use]
    pub fn take_delivered(&self) -> Vec<OutboundMessage> {
        self.delivered
            .lock()
            .map_or_else(|_| Vec::new(), |mut guard| std::mem::take(&mut *guard))
    }
}

impl ChannelOutboundPort for LocalChannel {
    fn channel_kind(&self) -> ChannelKind {
        ChannelKind::Local
    }

    fn send<'a>(
        &'a self,
        message: &'a OutboundMessage,
    ) -> BoxFuture<'a, Result<Option<String>, SolenError>> {
        Box::pin(async move {
            if message.conversation_key.is_official() {
                return Err(SolenError::PolicyDenied {
                    component: "local",
                    reason: "official_domain_forbidden",
                });
            }
            local_ipc::preflight_reply(message)?;
            let id = self.seq.fetch_add(1, Ordering::AcqRel);
            if let Ok(mut guard) = self.delivered.lock() {
                // Bound retained history so a long-lived daemon serving UDS turns cannot grow
                // memory without limit; UDS receipts come from the supervisor, never this buffer.
                if guard.len() >= MAX_LOCAL_DELIVERED_HISTORY {
                    let excess = guard
                        .len()
                        .saturating_add(1)
                        .saturating_sub(MAX_LOCAL_DELIVERED_HISTORY);
                    let _ = guard.drain(..excess);
                }
                guard.push(message.clone());
            }
            Ok(Some(format!("local-out-{}-{id}", self.instance_id)))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{ChannelRegistry, LocalChannel};
    use solen_core::channel::ChannelKind;
    use solen_core::content::ContentBlock;
    use solen_core::ports::{ChannelOutboundPort, OutboundMessage, ReadinessProbe};

    #[test]
    fn local_instance_prefix_is_fresh_simple_uuid_v4() {
        let id = super::new_local_instance_id();
        let parsed = uuid::Uuid::parse_str(&id).expect("uuid");
        assert_eq!(parsed.get_version_num(), 4);
        assert_eq!(parsed.simple().to_string(), id);
        assert_ne!(id, super::new_local_instance_id());
    }

    #[test]
    fn baseline_registry_is_ready_with_local_channel() {
        let registry = ChannelRegistry::baseline();
        assert_eq!(registry.descriptors().len(), 1);
        assert_eq!(
            registry.descriptors().first().map(|d| d.kind),
            Some(ChannelKind::Local)
        );
        assert!(registry.is_ready());
    }

    #[test]
    fn local_channel_builds_valid_inbound_and_records_outbound() {
        let ch = LocalChannel::new();
        let inbound = ch
            .build_inbound("cli-default", "owner", "Owner", "hello", None)
            .expect("valid local inbound");
        assert_eq!(inbound.channel, ChannelKind::Local);
        assert_eq!(inbound.conversation_key.as_str(), "local:cli-default");
        assert!(inbound.mentions_bot);
        assert_eq!(ch.channel_kind(), ChannelKind::Local);

        let outbound = OutboundMessage {
            conversation_key: inbound.conversation_key,
            reply_to_message_id: inbound.platform_msg_id,
            blocks: vec![ContentBlock::Text {
                text: "world".to_owned(),
            }],
        };
        let fut = ch.send(&outbound);
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        let forbidden = OutboundMessage {
            conversation_key: solen_core::channel::ConversationKey::parse("OfFiCiAl:dm:10001")
                .expect("key"),
            ..outbound.clone()
        };
        assert!(matches!(
            ch.send(&forbidden).as_mut().poll(&mut cx),
            std::task::Poll::Ready(Err(solen_core::error::SolenError::PolicyDenied { .. }))
        ));
        let mut pinned = fut;
        match pinned.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(Ok(Some(msg_id))) => {
                assert!(msg_id.starts_with("local-out-"));
            }
            std::task::Poll::Ready(other) => {
                panic!("expected immediate ready outbound send, got {other:?}")
            }
            std::task::Poll::Pending => panic!("local channel send should not pend"),
        }
        assert_eq!(ch.take_delivered().len(), 1);
        assert!(ch.delivered_messages().is_empty());
    }

    mod onebot_tests {
        use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        use aster_forge_utils::time::TimeSource;
        use axum::extract::ws::{Message as AxumWsMsg, WebSocketUpgrade};
        use axum::http::{HeaderMap, StatusCode};
        use axum::routing::{get, post};
        use axum::{Json, Router};
        use chrono::{DateTime, Utc};
        use futures_util::SinkExt as _;
        use serde_json::{Value, json};
        use solen_core::channel::{ChannelKind, ConversationKey};
        use solen_core::config::{OneBotConnectionMode, OneBotV11Config};
        use solen_core::content::{BoundedImage, ContentBlock};
        use solen_core::error::SolenError;
        use solen_core::ports::{
            BoxFuture, ChannelOutboundPort, InboundDispatchPort, InboundMessage, OutboundMessage,
            ReadinessProbe, ReverseWsIngressPort, SecretStore, SecretValue, WsAuthDecision,
        };
        use tokio::net::TcpListener;
        use tokio_util::sync::CancellationToken;

        use crate::media::{ImageFetchError, ImageFetchPort};
        use crate::{
            ChannelRouter, LocalChannel, OneBotChannelDeps, OneBotV11Channel, ReservedWebhookSlot,
            compute_jittered_backoff,
        };

        struct StaticClock(AtomicI64);
        impl StaticClock {
            fn new(ts: i64) -> Self {
                Self(AtomicI64::new(ts))
            }
            fn advance(&self, secs: i64) {
                self.0.fetch_add(secs, Ordering::AcqRel);
            }
        }
        impl solen_core::ports::MonotonicClock for StaticClock {
            fn now_monotonic(&self) -> Duration {
                Duration::from_secs(self.0.load(Ordering::Acquire).unsigned_abs())
            }
        }
        impl TimeSource for StaticClock {
            fn now(&self) -> DateTime<Utc> {
                DateTime::<Utc>::from_timestamp(self.0.load(Ordering::Acquire), 0).expect("ts")
            }
        }

        struct StaticSecrets {
            expected_ref: String,
            secret_value: String,
        }
        impl SecretStore for StaticSecrets {
            fn resolve<'a>(
                &'a self,
                secret_ref: &'a str,
            ) -> BoxFuture<'a, Result<Option<SecretValue>, SolenError>> {
                let matched = secret_ref == self.expected_ref;
                let value = self.secret_value.clone();
                Box::pin(async move {
                    if matched {
                        Ok(Some(SecretValue::new(value)))
                    } else {
                        Ok(None)
                    }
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

        #[derive(Default)]
        struct CaptureInbound(Mutex<Vec<InboundMessage>>);
        impl InboundDispatchPort for CaptureInbound {
            fn dispatch(&self, message: InboundMessage) -> BoxFuture<'_, Result<(), SolenError>> {
                self.0.lock().expect("lock").push(message);
                Box::pin(async { Ok(()) })
            }
        }

        struct SyntheticImageFetcher;
        impl ImageFetchPort for SyntheticImageFetcher {
            fn fetch_image<'a>(
                &'a self,
                url: &'a str,
                _max_bytes: usize,
            ) -> BoxFuture<'a, Result<BoundedImage, ImageFetchError>> {
                let is_public = url.starts_with("https://cdn.example.com/");
                Box::pin(async move {
                    if is_public {
                        Ok(BoundedImage::new(
                            "image/png",
                            vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A],
                        )
                        .expect("valid png"))
                    } else {
                        Err(ImageFetchError::Policy(
                            solen_core::net_policy::NetPolicyError::NonPublicIpBlocked {
                                ip: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                            },
                        ))
                    }
                })
            }
        }

        async fn spawn_mock_onebot_http_server() -> (
            std::net::SocketAddr,
            Arc<Mutex<Vec<(String, Value)>>>,
            tokio::task::JoinHandle<()>,
        ) {
            let sent_requests: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
            let req_log_group = Arc::clone(&sent_requests);
            let req_log_priv = Arc::clone(&sent_requests);

            let app = Router::new()
                .route(
                    "/send_group_msg",
                    post(move |headers: HeaderMap, Json(body): Json<Value>| {
                        let log = Arc::clone(&req_log_group);
                        async move {
                            let auth = headers
                                .get(axum::http::header::AUTHORIZATION)
                                .and_then(|v| v.to_str().ok());
                            if auth != Some("Bearer tok-synthetic-10001") {
                                return (StatusCode::UNAUTHORIZED, Json(json!({"retcode": 401})));
                            }
                            log.lock().expect("lock").push(("group".to_owned(), body));
                            (
                                StatusCode::OK,
                                Json(json!({"status": "ok", "retcode": 0, "data": {"message_id": 9001}})),
                            )
                        }
                    }),
                )
                .route(
                    "/send_private_msg",
                    post(move |Json(body): Json<Value>| {
                        let log = Arc::clone(&req_log_priv);
                        async move {
                            log.lock().expect("lock").push(("private".to_owned(), body));
                            (
                                StatusCode::OK,
                                Json(json!({"status": "ok", "retcode": 0, "data": {"message_id": 9002}})),
                            )
                        }
                    }),
                )
                .route(
                    "/get_msg",
                    post(|Json(body): Json<Value>| async move {
                        let id = body.get("message_id").and_then(Value::as_i64).unwrap_or(0);
                        Json(json!({
                            "status": "ok",
                            "retcode": 0,
                            "data": {
                                "message_id": id,
                                "message": [{"type": "text", "data": {"text": "quoted original context"}}]
                            }
                        }))
                    }),
                );

            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("addr");
            let server = tokio::spawn(async move {
                drop(axum::serve(listener, app).await);
            });
            (addr, sent_requests, server)
        }

        #[tokio::test]
        async fn onebot_http_api_quote_lookup_markdown_chunking_and_ssrf_image_degradation() {
            let (addr, sent_requests, server) = spawn_mock_onebot_http_server().await;

            let clock = Arc::new(StaticClock::new(1_700_000_000));
            let secrets = Arc::new(StaticSecrets {
                expected_ref: "${ONEBOT_TOKEN}".to_owned(),
                secret_value: "tok-synthetic-10001".to_owned(),
            });
            let sink = Arc::new(CaptureInbound::default());
            let cfg = OneBotV11Config {
                enabled: true,
                mode: OneBotConnectionMode::HttpOnly,
                http_api_url: Some(format!("http://{addr}")),
                access_token_ref: Some("${ONEBOT_TOKEN}".to_owned()),
                self_id: Some("10000".to_owned()),
                max_outbound_chars: 100,
                ..OneBotV11Config::default()
            };
            let channel = OneBotV11Channel::new(
                cfg,
                OneBotChannelDeps {
                    secret_store: Some(secrets),
                    time_source: clock,
                    inbound_sink: Some(Arc::clone(&sink) as Arc<dyn InboundDispatchPort>),
                    image_fetcher: Some(Arc::new(SyntheticImageFetcher)),
                },
            )
            .expect("build onebot");
            assert!(channel.is_ready());

            // 1. Inbound message with reply, @Bot, public image, private SSRF image, and voice.
            let frame = json!({
                "post_type": "message",
                "message_type": "group",
                "self_id": 10000,
                "group_id": 10001,
                "user_id": 10002,
                "message_id": 7001,
                "sender": {"nickname": "Tester"},
                "message": [
                    {"type": "reply", "data": {"id": "6999"}},
                    {"type": "at", "data": {"qq": "10000"}},
                    {"type": "text", "data": {"text": " look at images"}},
                    {"type": "image", "data": {"url": "https://cdn.example.com/ok.png"}},
                    {"type": "image", "data": {"url": "http://127.0.0.1/secret.png"}},
                    {"type": "record", "data": {"file": "a.amr"}}
                ]
            });
            channel
                .handle_inbound_text_frame(frame.to_string())
                .await
                .expect("handle inbound");

            // 2. Self-echo must be dropped silently.
            let self_echo = json!({
                "post_type": "message",
                "message_type": "group",
                "self_id": 10000,
                "group_id": 10001,
                "user_id": 10000,
                "message_id": 7002,
                "message": "bot echo"
            });
            channel
                .handle_inbound_text_frame(self_echo.to_string())
                .await
                .expect("handle self echo");

            let captured = sink.0.lock().expect("lock").clone();
            assert_eq!(captured.len(), 1);
            assert_eq!(channel.metrics_snapshot().dropped_self_echo, 1);
            let msg = captured.first().expect("first inbound");
            assert!(msg.mentions_bot);
            assert!(msg.blocks.iter().any(|b| matches!(
                b,
                ContentBlock::QuoteRef { quoted_message_id, preview: Some(p) }
                    if quoted_message_id == "6999" && p == "quoted original context"
            )));
            assert!(
                msg.blocks
                    .iter()
                    .any(|b| matches!(b, ContentBlock::Image { .. }))
            );
            assert!(msg.blocks.iter().any(|b| matches!(
                b,
                ContentBlock::Text { text } if text.contains("blocked_by_ssrf_policy")
            )));
            assert!(msg.blocks.iter().any(|b| matches!(
                b,
                ContentBlock::Text { text } if text == "[voice message omitted]"
            )));

            // 3. Outbound long Markdown code block splits cleanly across multiple group chunks.
            verify_outbound_group_and_private_chunks(&channel, &sent_requests).await;

            server.abort();
        }

        async fn verify_outbound_group_and_private_chunks(
            channel: &OneBotV11Channel,
            sent_requests: &Arc<Mutex<Vec<(String, Value)>>>,
        ) {
            let long_code = "Here is code:\n```rust\nfn one_alpha() { println!(\"1\"); }\nfn two_beta() { println!(\"2\"); }\nfn three_gamma() { println!(\"3\"); }\nfn four_delta() { println!(\"4\"); }\n```";
            let out_id = channel
                .send(&OutboundMessage {
                    conversation_key: ConversationKey::parse("group:10001").expect("key"),
                    reply_to_message_id: Some("7001".to_owned()),
                    blocks: vec![ContentBlock::Text {
                        text: long_code.to_owned(),
                    }],
                })
                .await
                .expect("send group chunks");
            assert_eq!(out_id.as_deref(), Some("9001"));

            let dm_id = channel
                .send(&OutboundMessage {
                    conversation_key: ConversationKey::parse("dm:10002").expect("dm"),
                    reply_to_message_id: None,
                    blocks: vec![ContentBlock::Text {
                        text: "private hello".to_owned(),
                    }],
                })
                .await
                .expect("send private");
            assert_eq!(dm_id.as_deref(), Some("9002"));

            let sent = sent_requests.lock().expect("lock").clone();
            let group_chunks: Vec<&Value> = sent
                .iter()
                .filter(|(k, _)| k == "group")
                .map(|(_, v)| v)
                .collect();
            assert!(
                group_chunks.len() >= 2,
                "expected multi-chunk outbound split"
            );
            assert!(sent.iter().any(|(k, _)| k == "private"));
        }

        #[tokio::test]
        async fn onebot_forward_ws_reconnects_after_drop_and_stops_immediately_on_cancel() {
            let conn_count = Arc::new(AtomicUsize::new(0));
            let conn_counter = Arc::clone(&conn_count);

            let app = Router::new().route(
                "/ws",
                get(move |ws: WebSocketUpgrade| {
                    let counter = Arc::clone(&conn_counter);
                    async move {
                        ws.on_upgrade(move |mut socket| async move {
                            let idx = counter.fetch_add(1, Ordering::AcqRel);
                            let hb = json!({
                                "post_type": "meta_event",
                                "meta_event_type": "heartbeat",
                                "self_id": 10000,
                                "interval": 5000,
                                "status": {"online": true}
                            });
                            drop(socket.send(AxumWsMsg::Text(hb.to_string().into())).await);
                            if idx == 0 {
                                // Drop first connection immediately to force backoff reconnect.
                                drop(socket.close().await);
                            } else {
                                let msg = json!({
                                    "post_type": "message",
                                    "message_type": "private",
                                    "self_id": 10000,
                                    "user_id": 10002,
                                    "message_id": 8001,
                                    "message": "after reconnect"
                                });
                                drop(socket.send(AxumWsMsg::Text(msg.to_string().into())).await);
                                // Wait until client closes cleanly on cancel.
                                while let Some(Ok(frame)) = socket.recv().await {
                                    if matches!(frame, AxumWsMsg::Close(_)) {
                                        break;
                                    }
                                }
                            }
                        })
                    }
                }),
            );

            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("addr");
            let server = tokio::spawn(async move {
                drop(axum::serve(listener, app).await);
            });

            let clock = Arc::new(StaticClock::new(1_700_000_000));
            let sink = Arc::new(CaptureInbound::default());
            let cfg = OneBotV11Config {
                enabled: true,
                mode: OneBotConnectionMode::ForwardWs,
                ws_url: Some(format!("ws://{addr}/ws")),
                reconnect_initial_ms: 50,
                reconnect_max_ms: 200,
                heartbeat_timeout_secs: 10,
                ..OneBotV11Config::default()
            };
            let elapsed = Arc::new(StaticClock::new(0));
            let channel = Arc::new(
                OneBotV11Channel::new_with_monotonic_clock(
                    cfg,
                    OneBotChannelDeps {
                        secret_store: None,
                        time_source: clock,
                        inbound_sink: Some(Arc::clone(&sink) as Arc<dyn InboundDispatchPort>),
                        image_fetcher: None,
                    },
                    elapsed.clone(),
                )
                .expect("build forward ws"),
            );

            let cancel = CancellationToken::new();
            let handle = Arc::clone(&channel).spawn_forward_ws(cancel.clone());

            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if sink.0.lock().expect("lock").len() == 1 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("should reconnect and receive message on second connection");

            assert!(conn_count.load(Ordering::Acquire) >= 2);
            assert!(channel.metrics_snapshot().reconnects >= 1);
            assert!(channel.metrics_snapshot().heartbeats >= 2);
            assert!(channel.is_ready());

            // Stale heartbeat beyond timeout marks probe not ready.
            elapsed.advance(20);
            assert!(!channel.is_ready());

            // Cancel shuts down forward WS task immediately.
            cancel.cancel();
            tokio::time::timeout(Duration::from_secs(2), handle)
                .await
                .expect("forward ws exits immediately on cancel")
                .expect("join ok");

            server.abort();
        }

        #[tokio::test]
        async fn reverse_ws_constant_time_auth_router_and_backoff_bounds() {
            let clock = Arc::new(StaticClock::new(1_700_000_000));
            let secrets = Arc::new(StaticSecrets {
                expected_ref: "onebot_secret".to_owned(),
                secret_value: "correct-horse-token-10001".to_owned(),
            });
            let cfg = OneBotV11Config {
                enabled: true,
                mode: OneBotConnectionMode::ReverseWs,
                access_token_ref: Some("onebot_secret".to_owned()),
                ..OneBotV11Config::default()
            };
            let channel = OneBotV11Channel::new(
                cfg,
                OneBotChannelDeps {
                    secret_store: Some(secrets),
                    time_source: clock,
                    inbound_sink: None,
                    image_fetcher: None,
                },
            )
            .expect("build reverse ws");

            assert_eq!(
                channel.authorize(None, None).await.expect("no tok"),
                WsAuthDecision::Unauthorized
            );
            assert_eq!(
                channel
                    .authorize(Some("Bearer wrong-token"), None)
                    .await
                    .expect("wrong bearer"),
                WsAuthDecision::Unauthorized
            );
            assert_eq!(
                channel
                    .authorize(Some("Bearer correct-horse-token-10001"), None)
                    .await
                    .expect("valid bearer"),
                WsAuthDecision::Authorized
            );
            assert_eq!(
                channel
                    .authorize(None, Some("correct-horse-token-10001"))
                    .await
                    .expect("valid query"),
                WsAuthDecision::Authorized
            );

            // ChannelRouter routes Local and blocks unregistered official: / Feishu Fail-Closed.
            let mut router = ChannelRouter::new();
            let local = Arc::new(LocalChannel::new());
            router.register_outbound(
                "Local",
                Arc::clone(&local) as Arc<dyn ChannelOutboundPort>,
                None,
            );
            router.register_webhook(Arc::new(ReservedWebhookSlot::feishu()));
            router.register_webhook(Arc::new(ReservedWebhookSlot::qq_official()));
            assert!(router.is_ready());
            assert!(
                router
                    .send_routed(&OutboundMessage {
                        conversation_key: ConversationKey::parse("local:r1").expect("k"),
                        reply_to_message_id: None,
                        blocks: vec![ContentBlock::Text {
                            text: "routed".to_owned(),
                        }],
                    })
                    .await
                    .is_ok()
            );
            assert!(
                router
                    .send_routed(&OutboundMessage {
                        conversation_key: ConversationKey::parse("official:group:10001")
                            .expect("official"),
                        reply_to_message_id: None,
                        blocks: vec![ContentBlock::Text {
                            text: "blocked".to_owned(),
                        }],
                    })
                    .await
                    .is_err()
            );
            let feishu_slot = router.webhook(ChannelKind::Feishu).expect("feishu slot");
            assert!(
                feishu_slot
                    .handle_webhook(solen_core::ports::WebhookRequest {
                        signature: None,
                        timestamp: None,
                        nonce: None,
                        auxiliary: None,
                        body: b"{}"
                    })
                    .await
                    .is_err()
            );

            // Backoff bounds stay within [initial, max].
            let b0 = compute_jittered_backoff(100, 1_000, 0);
            let b5 = compute_jittered_backoff(100, 1_000, 5);
            assert!(b0 >= Duration::from_millis(100) && b0 <= Duration::from_secs(1));
            assert_eq!(b5, Duration::from_secs(1));
        }
    }
}

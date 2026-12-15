//! `OneBot` v11 (`NapCat`) production channel adapter: Forward WS, Reverse WS, HTTP API,
//! constant-time token auth, self-echo filtering, quote lookup, and SSRF-bounded image intake.

pub mod protocol;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aster_forge_http::{HttpClient, ResponseBodyError, read_reqwest_body_limited};
use aster_forge_utils::time::TimeSource;
use futures_util::{SinkExt as _, StreamExt as _};
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use serde_json::{Value, json};
use solen_core::channel::ChannelKind;
use solen_core::config::{OneBotConnectionMode, OneBotV11Config};
use solen_core::content::ContentBlock;
use solen_core::error::SolenError;
use solen_core::ports::{
    BoxFuture, ChannelOutboundPort, InboundDispatchPort, InboundMessage, OutboundMessage,
    ReadinessProbe, ReverseWsIngressPort, SecretStore, WsAuthDecision, WsFrameSender,
};
use subtle::ConstantTimeEq as _;
use tokio::sync::{mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::chunking::split_markdown_safe;
use crate::media::{ImageFetchPort, ImageFetcher};
use crate::onebot::protocol::{
    OneBotApiResponse, OneBotFrame, OneBotMessageEvent, OneBotMetaEvent, OneBotSegment,
    encode_outbound_segments, extract_quote_preview, parse_message_value, parse_onebot_frame,
    resolve_outbound_target, unsupported_segment_placeholder,
};

/// Maximum characters kept in a resolved `QuoteRef` preview excerpt.
const MAX_QUOTE_PREVIEW_CHARS: usize = 240;
/// Bounded queue depth for outbound `WebSocket` frames on a forward connection.
const FORWARD_WS_OUTBOUND_QUEUE: usize = 64;

/// Operational counters exposed for diagnostics and metrics tests (zero message payloads).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OneBotMetricsSnapshot {
    /// Whether an active WS connection is currently established (or `HttpOnly` is configured).
    pub connected: bool,
    /// Total accepted inbound message events dispatched.
    pub messages_in: u64,
    /// Total outbound message chunks delivered.
    pub messages_out: u64,
    /// Inbound self-echo events dropped by `self_id` loop guard.
    pub dropped_self_echo: u64,
    /// Total heartbeat / lifecycle meta events observed.
    pub heartbeats: u64,
    /// Total forward `WebSocket` reconnect attempts.
    pub reconnects: u64,
    /// Unix timestamp of the most recent connection or heartbeat activity.
    pub last_heartbeat_unix: i64,
}

#[derive(Default)]
struct OneBotMetrics {
    messages_in: AtomicU64,
    messages_out: AtomicU64,
    dropped_self_echo: AtomicU64,
    heartbeats: AtomicU64,
    reconnects: AtomicU64,
    last_heartbeat_unix: AtomicI64,
}

struct ActiveWsSlot {
    conn_id: u64,
    sender: Arc<dyn WsFrameSender>,
}

struct MpscWsSender {
    tx: mpsc::Sender<String>,
    close_cancel: CancellationToken,
}

impl WsFrameSender for MpscWsSender {
    fn send_text(&self, payload: String) -> Result<(), SolenError> {
        self.tx
            .try_send(payload)
            .map_err(|_err| SolenError::Transient {
                component: "channels",
                detail: "onebot websocket outbound queue full or closed".to_owned(),
            })
    }

    fn close(&self) {
        self.close_cancel.cancel();
    }
}

/// Dependencies required to instantiate [`OneBotV11Channel`].
pub struct OneBotChannelDeps {
    /// Optional dual-track secret store for resolving `access_token_ref` (`${ENV_VAR}` or DB).
    pub secret_store: Option<Arc<dyn SecretStore>>,
    /// Injected wall-clock source for heartbeat readiness evaluation.
    pub time_source: Arc<dyn TimeSource>,
    /// Optional inbound sink (can also be bound later via [`OneBotV11Channel::set_inbound_sink`]).
    pub inbound_sink: Option<Arc<dyn InboundDispatchPort>>,
    /// Optional custom image fetcher (defaults to production SSRF-hardened [`ImageFetcher`]).
    pub image_fetcher: Option<Arc<dyn ImageFetchPort>>,
}

/// Production `OneBot` v11 (`NapCat`) channel adapter implementing outbound delivery, reverse WS
/// ingress, forward WS reconnecting client, HTTP API actions, and live [`ReadinessProbe`].
pub struct OneBotV11Channel {
    config: OneBotV11Config,
    http_client: HttpClient,
    secret_store: Option<Arc<dyn SecretStore>>,
    time_source: Arc<dyn TimeSource>,
    image_fetcher: Arc<dyn ImageFetchPort>,
    inbound_sink: Mutex<Option<Arc<dyn InboundDispatchPort>>>,
    learned_self_id: Mutex<Option<String>>,
    active_ws: Mutex<Option<ActiveWsSlot>>,
    next_conn_id: AtomicU64,
    connected: AtomicBool,
    pending_actions: Mutex<BTreeMap<String, oneshot::Sender<OneBotApiResponse>>>,
    metrics: OneBotMetrics,
}

impl std::fmt::Debug for OneBotV11Channel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OneBotV11Channel")
            .field("config", &self.config)
            .field("connected", &self.connected.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl OneBotV11Channel {
    /// Constructs a new [`OneBotV11Channel`] from validated [`OneBotV11Config`] and dependencies.
    ///
    /// # Errors
    /// Returns [`SolenError::Internal`] if the underlying HTTP client cannot be built.
    pub fn new(config: OneBotV11Config, deps: OneBotChannelDeps) -> Result<Self, SolenError> {
        let timeout = Duration::from_millis(config.http_timeout_ms.max(500));
        let http_client = HttpClient::builder()
            .user_agent(concat!("solen-onebot/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(5).min(timeout))
            .read_timeout(timeout)
            .timeout(timeout)
            .no_proxy()
            .build()
            .map_err(|err| SolenError::Internal {
                component: "channels",
                detail: format!("failed to build onebot http client: {err}"),
            })?;

        let initial_self_id = config
            .self_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        let image_fetcher = deps
            .image_fetcher
            .unwrap_or_else(|| Arc::new(ImageFetcher::new()));

        Ok(Self {
            config,
            http_client,
            secret_store: deps.secret_store,
            time_source: deps.time_source,
            image_fetcher,
            inbound_sink: Mutex::new(deps.inbound_sink),
            learned_self_id: Mutex::new(initial_self_id),
            active_ws: Mutex::new(None),
            next_conn_id: AtomicU64::new(1),
            connected: AtomicBool::new(false),
            pending_actions: Mutex::new(BTreeMap::new()),
            metrics: OneBotMetrics::default(),
        })
    }

    /// Binds or replaces the Layer 2 inbound message sink (called at Layer 3 assembly time).
    pub fn set_inbound_sink(&self, sink: Arc<dyn InboundDispatchPort>) {
        if let Ok(mut guard) = self.inbound_sink.lock() {
            *guard = Some(sink);
        }
    }

    /// Returns a read-only snapshot of connection and message metrics.
    #[must_use]
    pub fn metrics_snapshot(&self) -> OneBotMetricsSnapshot {
        OneBotMetricsSnapshot {
            connected: self.connected.load(Ordering::Acquire),
            messages_in: self.metrics.messages_in.load(Ordering::Acquire),
            messages_out: self.metrics.messages_out.load(Ordering::Acquire),
            dropped_self_echo: self.metrics.dropped_self_echo.load(Ordering::Acquire),
            heartbeats: self.metrics.heartbeats.load(Ordering::Acquire),
            reconnects: self.metrics.reconnects.load(Ordering::Acquire),
            last_heartbeat_unix: self.metrics.last_heartbeat_unix.load(Ordering::Acquire),
        }
    }

    /// Returns the currently configured or dynamically learned bot `self_id`, if known.
    #[must_use]
    pub fn self_id(&self) -> Option<String> {
        self.learned_self_id
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
    }

    /// Spawns the resilient Forward `WebSocket` client loop with jittered exponential backoff,
    /// heartbeat liveness checks, bounded frame limits, and immediate cancellation shutdown.
    #[must_use]
    pub fn spawn_forward_ws(self: Arc<Self>, cancel: CancellationToken) -> JoinHandle<()> {
        tokio::spawn(async move {
            self.run_forward_ws_loop(cancel).await;
        })
    }

    async fn run_forward_ws_loop(self: Arc<Self>, cancel: CancellationToken) {
        let Some(ws_url) = self
            .config
            .ws_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
        else {
            aster_forge_logging::warn!("onebot forward_ws loop skipped: ws_url is not configured");
            return;
        };

        let mut attempt: u32 = 0;
        loop {
            if cancel.is_cancelled() {
                break;
            }
            let session_outcome = self.run_single_forward_session(&ws_url, &cancel).await;
            if cancel.is_cancelled() {
                break;
            }
            if session_outcome == SessionExit::HadTraffic {
                attempt = 0;
            } else {
                attempt = attempt.saturating_add(1);
            }
            self.metrics.reconnects.fetch_add(1, Ordering::AcqRel);
            let delay = compute_jittered_backoff(
                self.config.reconnect_initial_ms,
                self.config.reconnect_max_ms,
                attempt,
            );
            aster_forge_logging::warn!(
                attempt = attempt,
                backoff_ms = delay.as_millis(),
                "onebot forward_ws disconnected; scheduling reconnect"
            );
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                () = tokio::time::sleep(delay) => {}
            }
        }
    }

    async fn build_forward_request(
        &self,
        ws_url: &str,
    ) -> Option<tokio_tungstenite::tungstenite::http::Request<()>> {
        let mut request = match ws_url.into_client_request() {
            Ok(req) => req,
            Err(err) => {
                aster_forge_logging::warn!(error = %err, "invalid onebot forward ws_url");
                return None;
            }
        };
        match self.resolve_configured_token().await {
            Ok(Some(token)) => {
                let mut header_val =
                    http::HeaderValue::from_str(&format!("Bearer {token}")).ok()?;
                header_val.set_sensitive(true);
                request.headers_mut().insert(AUTHORIZATION, header_val);
            }
            Ok(None) => {}
            Err(err) => {
                aster_forge_logging::warn!(
                    error_kind = err.kind().as_str(),
                    "failed resolving onebot access_token_ref"
                );
                return None;
            }
        }
        Some(request)
    }

    async fn run_single_forward_session(
        self: &Arc<Self>,
        ws_url: &str,
        cancel: &CancellationToken,
    ) -> SessionExit {
        let Some(request) = self.build_forward_request(ws_url).await else {
            return SessionExit::ImmediateFailure;
        };

        let mut ws_cfg = WebSocketConfig::default();
        ws_cfg.max_frame_size = Some(self.config.max_ws_frame_bytes);
        ws_cfg.max_message_size = Some(self.config.max_ws_frame_bytes);

        let connect_fut =
            tokio_tungstenite::connect_async_with_config(request, Some(ws_cfg), false);
        let connect_res = tokio::select! {
            biased;
            () = cancel.cancelled() => return SessionExit::ImmediateFailure,
            res = connect_fut => res,
        };
        let (ws_stream, _resp) = match connect_res {
            Ok(pair) => pair,
            Err(err) => {
                aster_forge_logging::warn!(error = %err, "onebot forward_ws connect failed");
                return SessionExit::ImmediateFailure;
            }
        };

        let (mut ws_sink, mut ws_read) = ws_stream.split();
        let (out_tx, mut out_rx) = mpsc::channel::<String>(FORWARD_WS_OUTBOUND_QUEUE);
        let session_cancel = cancel.child_token();
        let sender = Arc::new(MpscWsSender {
            tx: out_tx,
            close_cancel: session_cancel.clone(),
        });
        let conn_id = self.register_ws_connection(sender);
        let heartbeat_timeout = Duration::from_secs(self.config.heartbeat_timeout_secs.max(5));
        let mut had_traffic = false;
        let mut inbound = JoinSet::new();

        loop {
            tokio::select! {
                biased;
                () = session_cancel.cancelled() => {
                    drop(tokio::time::timeout(Duration::from_millis(500), ws_sink.send(WsMessage::Close(None))).await);
                    break;
                }
                Some(_) = inbound.join_next(), if !inbound.is_empty() => {}
                maybe_out = out_rx.recv() => {
                    let Some(payload) = maybe_out else {
                        break;
                    };
                    if !matches!(session_cancel.run_until_cancelled(ws_sink.send(WsMessage::Text(payload.into()))).await, Some(Ok(()))) {
                        break;
                    }
                }
                timed_in = tokio::time::timeout(heartbeat_timeout, ws_read.next()) => {
                    let Ok(Some(frame_res)) = timed_in else {
                        if timed_in.is_err() {
                            aster_forge_logging::warn!("onebot forward_ws heartbeat timeout elapsed; reconnecting");
                        }
                        break;
                    };
                    if session_cancel.run_until_cancelled(self.process_ws_frame(
                        frame_res, &mut ws_sink, &mut had_traffic, &mut inbound, conn_id
                    )).await != Some(true) {
                        break;
                    }
                }
            }
        }

        inbound.shutdown().await;
        self.unregister_ws_connection(conn_id);
        if had_traffic {
            SessionExit::HadTraffic
        } else {
            SessionExit::ImmediateFailure
        }
    }

    async fn process_ws_frame<S>(
        self: &Arc<Self>,
        frame_res: Result<WsMessage, tokio_tungstenite::tungstenite::Error>,
        ws_sink: &mut S,
        had_traffic: &mut bool,
        inbound: &mut JoinSet<()>,
        conn_id: u64,
    ) -> bool
    where
        S: futures_util::Sink<WsMessage, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
    {
        match frame_res {
            Ok(WsMessage::Text(text)) => {
                *had_traffic = true;
                match Arc::clone(self).prepare_text_frame(conn_id, text.to_string()) {
                    Ok(Some(work)) if inbound.len() < solen_core::ports::MAX_WS_INBOUND_TASKS => {
                        inbound.spawn(async move {
                            if let Err(err) = work.await {
                                aster_forge_logging::warn!(
                                    error_kind = err.kind().as_str(),
                                    "onebot inbound dispatch failed"
                                );
                            }
                        });
                    }
                    Ok(Some(_)) => aster_forge_logging::warn!(
                        "onebot inbound capacity exceeded; dropping message"
                    ),
                    Ok(None) => {}
                    Err(err) => aster_forge_logging::warn!(
                        error_kind = err.kind().as_str(),
                        "invalid onebot frame"
                    ),
                }
                true
            }
            Ok(WsMessage::Ping(data)) => {
                *had_traffic = true;
                self.touch_heartbeat();
                ws_sink.send(WsMessage::Pong(data)).await.is_ok()
            }
            Ok(WsMessage::Pong(_)) => {
                *had_traffic = true;
                self.touch_heartbeat();
                true
            }
            Ok(WsMessage::Close(_)) => false,
            Ok(WsMessage::Binary(_) | WsMessage::Frame(_)) => true,
            Err(err) => {
                aster_forge_logging::warn!(error = %err, "onebot forward_ws read error");
                false
            }
        }
    }

    /// Calls `get_msg` via `OneBot` HTTP API (or active `WebSocket` action) to fetch a quoted
    /// message preview excerpt on demand.
    ///
    /// # Errors
    /// Returns [`SolenError`] if neither HTTP API nor an active WS connection is available or the call fails.
    pub async fn get_msg_preview(&self, message_id: &str) -> Result<Option<String>, SolenError> {
        let id_val = message_id
            .trim()
            .parse::<i64>()
            .map_or_else(|_| Value::String(message_id.to_owned()), Value::from);
        let data = self
            .call_action("get_msg", json!({ "message_id": id_val }))
            .await?;
        let Some(msg_field) = data.get("message").or_else(|| data.get("raw_message")) else {
            return Ok(None);
        };
        let segments = parse_message_value(msg_field);
        Ok(extract_quote_preview(&segments, MAX_QUOTE_PREVIEW_CHARS))
    }

    /// Executes an `OneBot` v11 action (`send_group_msg`, `send_private_msg`, `get_msg`), preferring
    /// the configured HTTP API and falling back to the active `WebSocket` connection.
    ///
    /// # Errors
    /// Returns [`SolenError`] on network timeout, non-zero `retcode`, oversized response, or missing transport.
    pub async fn call_action(&self, action: &str, params: Value) -> Result<Value, SolenError> {
        if let Some(base_url) = self
            .config
            .http_api_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return self.call_http_action(base_url, action, params).await;
        }
        self.call_ws_action(action, params).await
    }

    async fn call_http_action(
        &self,
        base_url: &str,
        action: &str,
        params: Value,
    ) -> Result<Value, SolenError> {
        let trimmed = base_url.trim_end_matches('/');
        let url = format!("{trimmed}/{action}");
        let timeout = Duration::from_millis(self.config.http_timeout_ms.max(500));

        let mut req = self
            .http_client
            .post(&url)
            .timeout(timeout)
            .header(CONTENT_TYPE, "application/json")
            .body(params.to_string());

        if let Some(token) = self.resolve_configured_token().await? {
            req = req.header(AUTHORIZATION, format!("Bearer {token}"));
        }

        let response = req.send().await.map_err(|err| SolenError::Transient {
            component: "channels",
            detail: format!(
                "onebot http action '{action}' transport error: {}",
                err.is_timeout()
            ),
        })?;

        let status = response.status();
        let body = read_reqwest_body_limited(response, self.config.max_http_response_bytes)
            .await
            .map_err(|err| match err {
                ResponseBodyError::TooLarge { limit } => SolenError::Permanent {
                    component: "channels",
                    detail: format!("onebot http response exceeded {limit} bytes"),
                },
                ResponseBodyError::Read(transport) => SolenError::Transient {
                    component: "channels",
                    detail: format!("onebot http read failed ({:?})", transport.kind()),
                },
            })?;

        if status.is_server_error() || status.as_u16() == 429 {
            return Err(SolenError::Transient {
                component: "channels",
                detail: format!(
                    "onebot http action '{action}' returned HTTP {}",
                    status.as_u16()
                ),
            });
        }
        if !status.is_success() {
            return Err(SolenError::Permanent {
                component: "channels",
                detail: format!(
                    "onebot http action '{action}' rejected HTTP {}",
                    status.as_u16()
                ),
            });
        }

        let parsed: Value =
            serde_json::from_slice(&body).map_err(|_err| SolenError::Permanent {
                component: "channels",
                detail: format!("onebot http action '{action}' returned invalid JSON"),
            })?;
        validate_onebot_api_envelope(action, &parsed)
    }

    async fn call_ws_action(&self, action: &str, params: Value) -> Result<Value, SolenError> {
        let sender = self
            .active_ws
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(|slot| Arc::clone(&slot.sender)))
            .ok_or_else(|| SolenError::Transient {
                component: "channels",
                detail: format!("onebot websocket not connected for action '{action}'"),
            })?;

        let echo = Uuid::new_v4().simple().to_string();
        let (tx, rx) = oneshot::channel();
        if let Ok(mut pending) = self.pending_actions.lock() {
            pending.insert(echo.clone(), tx);
        }

        let frame = json!({
            "action": action,
            "params": params,
            "echo": echo,
        });
        if let Err(err) = sender.send_text(frame.to_string()) {
            if let Ok(mut pending) = self.pending_actions.lock() {
                pending.remove(&echo);
            }
            return Err(err);
        }

        let timeout = Duration::from_millis(self.config.http_timeout_ms.max(500));
        let Ok(received) = tokio::time::timeout(timeout, rx).await else {
            if let Ok(mut pending) = self.pending_actions.lock() {
                pending.remove(&echo);
            }
            return Err(SolenError::Transient {
                component: "channels",
                detail: format!("onebot ws action '{action}' timed out"),
            });
        };
        let Ok(resp) = received else {
            return Err(SolenError::Transient {
                component: "channels",
                detail: format!("onebot ws disconnected while awaiting '{action}'"),
            });
        };
        if resp.retcode != 0 || resp.status == "failed" {
            return Err(SolenError::Permanent {
                component: "channels",
                detail: format!(
                    "onebot ws action '{action}' failed with retcode {}",
                    resp.retcode
                ),
            });
        }
        Ok(resp.data)
    }

    /// Processes a single UTF-8 JSON text frame received from either Forward WS or Reverse WS.
    ///
    /// # Errors
    /// Returns [`SolenError`] if frame size exceeds the hard ceiling or inbound dispatch fails.
    pub async fn handle_inbound_text_frame(&self, raw: String) -> Result<(), SolenError> {
        if let Some(event) = self.route_frame(&raw)? {
            self.handle_message_event(event).await?;
        }
        Ok(())
    }

    fn route_frame(&self, raw: &str) -> Result<Option<OneBotMessageEvent>, SolenError> {
        if raw.len() > self.config.max_ws_frame_bytes {
            return Err(SolenError::PolicyDenied {
                component: "channels",
                reason: "ws_frame_too_large",
            });
        }
        self.touch_heartbeat();
        match parse_onebot_frame(raw) {
            OneBotFrame::Meta(meta) => {
                self.handle_meta_event(&meta);
                Ok(None)
            }
            OneBotFrame::ApiResponse(resp) => {
                if let Ok(mut pending) = self.pending_actions.lock()
                    && let Some(waiter) = pending.remove(&resp.echo)
                {
                    drop(waiter.send(resp));
                }
                Ok(None)
            }
            OneBotFrame::Message(event) => Ok(Some(event)),
            OneBotFrame::Ignored => Ok(None),
        }
    }

    fn handle_meta_event(&self, meta: &OneBotMetaEvent) {
        self.metrics.heartbeats.fetch_add(1, Ordering::AcqRel);
        if let Some(sid) = meta
            .self_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && let Ok(mut guard) = self.learned_self_id.lock()
        {
            *guard = Some(sid.to_owned());
        }
        if meta.online == Some(false) {
            self.connected.store(false, Ordering::Release);
        } else {
            self.connected.store(true, Ordering::Release);
        }
    }

    async fn handle_message_event(&self, event: OneBotMessageEvent) -> Result<(), SolenError> {
        if !event.self_id.is_empty()
            && let Ok(mut guard) = self.learned_self_id.lock()
            && guard.is_none()
        {
            *guard = Some(event.self_id.clone());
        }
        let configured_self = self.self_id();
        if event.is_self_echo(configured_self.as_deref()) {
            self.metrics
                .dropped_self_echo
                .fetch_add(1, Ordering::AcqRel);
            return Ok(());
        }

        let conversation_key = event.conversation_key()?;
        let visibility = event.visibility();
        let mentions_bot = event.mentions_bot(configured_self.as_deref());
        let event_id = event.event_id();
        let blocks = self.normalize_segments(&event.segments).await;
        if blocks.is_empty() {
            return Ok(());
        }

        let inbound = InboundMessage {
            channel: ChannelKind::QqPrivate,
            conversation_key,
            event_id,
            platform_msg_id: Some(event.message_id),
            sender_id: event.user_id,
            sender_name: event.sender_name,
            visibility,
            mentions_bot,
            blocks,
            model_alias: None,
        };

        self.metrics.messages_in.fetch_add(1, Ordering::AcqRel);
        let sink = self
            .inbound_sink
            .lock()
            .ok()
            .and_then(|guard| guard.clone());
        if let Some(dispatcher) = sink {
            dispatcher.dispatch(inbound).await?;
        }
        Ok(())
    }

    async fn normalize_segments(&self, segments: &[OneBotSegment]) -> Vec<ContentBlock> {
        let mut blocks = Vec::with_capacity(segments.len());
        for seg in segments {
            match seg {
                OneBotSegment::Text(text) => {
                    if !text.is_empty() {
                        blocks.push(ContentBlock::Text { text: text.clone() });
                    }
                }
                OneBotSegment::At { .. } => {}
                OneBotSegment::Reply { message_id } => {
                    let preview = if self.config.fetch_quote_context {
                        match self.get_msg_preview(message_id).await {
                            Ok(found) => found,
                            Err(err) => {
                                aster_forge_logging::debug!(
                                    error_kind = err.kind().as_str(),
                                    "onebot quote get_msg lookup degraded to empty preview"
                                );
                                None
                            }
                        }
                    } else {
                        None
                    };
                    blocks.push(ContentBlock::QuoteRef {
                        quoted_message_id: message_id.clone(),
                        preview,
                    });
                }
                OneBotSegment::Image { url } => {
                    match self
                        .image_fetcher
                        .fetch_image(url, self.config.max_image_bytes)
                        .await
                    {
                        Ok(image) => blocks.push(ContentBlock::Image { image }),
                        Err(err) => {
                            let reason = err.safe_degrade_reason();
                            aster_forge_logging::warn!(
                                reason = reason,
                                "onebot inbound image degraded safely"
                            );
                            blocks.push(ContentBlock::Text {
                                text: format!("[image omitted: {reason}]"),
                            });
                        }
                    }
                }
                OneBotSegment::Unsupported { kind } => {
                    blocks.push(ContentBlock::Text {
                        text: unsupported_segment_placeholder(kind).to_owned(),
                    });
                }
            }
        }
        blocks
    }

    async fn resolve_configured_token(&self) -> Result<Option<String>, SolenError> {
        let Some(token_ref) = self
            .config
            .access_token_ref
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Ok(None);
        };
        let Some(store) = &self.secret_store else {
            return Err(SolenError::Permanent {
                component: "channels",
                detail: "secret store unavailable to resolve onebot access_token_ref".to_owned(),
            });
        };
        let resolved = store.resolve(token_ref).await?;
        let Some(secret) = resolved else {
            return Err(SolenError::Permanent {
                component: "channels",
                detail: "configured onebot access_token_ref resolved to empty secret".to_owned(),
            });
        };
        if secret.expose().chars().any(char::is_control) {
            return Err(SolenError::Permanent {
                component: "channels",
                detail: "invalid onebot token characters".to_owned(),
            });
        }
        let val = secret.expose().trim();
        if val.is_empty() {
            return Err(SolenError::Permanent {
                component: "channels",
                detail: "configured onebot access_token_ref resolved to blank secret".to_owned(),
            });
        }
        Ok(Some(val.to_owned()))
    }

    fn register_ws_connection(&self, sender: Arc<dyn WsFrameSender>) -> u64 {
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut guard) = self.active_ws.lock()
            && let Some(prev) = guard.replace(ActiveWsSlot { conn_id, sender })
        {
            prev.sender.close();
        }
        self.connected.store(true, Ordering::Release);
        self.touch_heartbeat();
        conn_id
    }

    fn unregister_ws_connection(&self, conn_id: u64) {
        let mut cleared = false;
        if let Ok(mut guard) = self.active_ws.lock()
            && guard.as_ref().is_some_and(|slot| slot.conn_id == conn_id)
        {
            *guard = None;
            cleared = true;
        }
        if cleared {
            self.connected.store(false, Ordering::Release);
            if let Ok(mut pending) = self.pending_actions.lock() {
                pending.clear();
            }
        }
    }

    fn touch_heartbeat(&self) {
        let now = read_now_unix(&*self.time_source);
        self.metrics
            .last_heartbeat_unix
            .store(now, Ordering::Release);
    }
}

impl ReadinessProbe for OneBotV11Channel {
    fn component_name(&self) -> &'static str {
        "onebot_v11"
    }

    fn is_ready(&self) -> bool {
        if !self.config.enabled {
            return true;
        }
        if self.config.mode == OneBotConnectionMode::HttpOnly {
            return self
                .config
                .http_api_url
                .as_deref()
                .map(str::trim)
                .is_some_and(|u| !u.is_empty());
        }
        if !self.connected.load(Ordering::Acquire) {
            return false;
        }
        let last = self.metrics.last_heartbeat_unix.load(Ordering::Acquire);
        if last == 0 {
            return false;
        }
        let now = read_now_unix(&*self.time_source);
        let timeout_secs = i64::try_from(self.config.heartbeat_timeout_secs).unwrap_or(i64::MAX);
        now.saturating_sub(last) <= timeout_secs
    }
}

impl ChannelOutboundPort for OneBotV11Channel {
    fn channel_kind(&self) -> ChannelKind {
        ChannelKind::QqPrivate
    }

    fn send<'a>(
        &'a self,
        message: &'a OutboundMessage,
    ) -> BoxFuture<'a, Result<Option<String>, SolenError>> {
        Box::pin(async move {
            let (action, id_field, target_id) = resolve_outbound_target(&message.conversation_key)?;
            let rendered = render_outbound_text(&message.blocks);
            if rendered.trim().is_empty() {
                return Ok(None);
            }
            let chunks = split_markdown_safe(&rendered, self.config.max_outbound_chars);
            let mut first_msg_id: Option<String> = None;

            for (idx, chunk) in chunks.into_iter().enumerate() {
                let reply_ref = if idx == 0 {
                    message.reply_to_message_id.as_deref()
                } else {
                    None
                };
                let segments = encode_outbound_segments(reply_ref, &chunk);
                let mut params = serde_json::Map::new();
                params.insert(id_field.to_owned(), Value::from(target_id));
                params.insert("message".to_owned(), segments);
                let data = self.call_action(action, Value::Object(params)).await?;
                self.metrics.messages_out.fetch_add(1, Ordering::AcqRel);
                if first_msg_id.is_none() {
                    first_msg_id = data.get("message_id").and_then(|v| match v {
                        Value::String(s) => Some(s.clone()),
                        Value::Number(n) => Some(n.to_string()),
                        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => None,
                    });
                }
            }
            Ok(first_msg_id)
        })
    }
}

impl ReverseWsIngressPort for OneBotV11Channel {
    fn prepare_text_frame(
        self: Arc<Self>,
        _connection_id: u64,
        payload: String,
    ) -> Result<Option<BoxFuture<'static, Result<(), SolenError>>>, SolenError> {
        let Some(event) = self.route_frame(&payload)? else {
            return Ok(None);
        };
        Ok(Some(Box::pin(async move {
            self.handle_message_event(event).await
        })))
    }

    fn channel_kind(&self) -> ChannelKind {
        ChannelKind::QqPrivate
    }

    fn mount_path(&self) -> &str {
        &self.config.reverse_ws_path
    }

    fn max_frame_bytes(&self) -> usize {
        self.config.max_ws_frame_bytes
    }

    fn authorize<'a>(
        &'a self,
        authorization_header: Option<&'a str>,
        query_access_token: Option<&'a str>,
    ) -> BoxFuture<'a, Result<WsAuthDecision, SolenError>> {
        Box::pin(async move {
            // Fail-Closed: reverse WS requires a configured, non-empty secret token.
            let Ok(Some(expected)) = self.resolve_configured_token().await else {
                return Ok(WsAuthDecision::Unauthorized);
            };
            let candidate = extract_bearer_token(authorization_header)
                .or_else(|| query_access_token.map(str::trim).filter(|s| !s.is_empty()));
            let Some(presented) = candidate else {
                return Ok(WsAuthDecision::Unauthorized);
            };
            if constant_time_token_eq(expected.as_bytes(), presented.as_bytes()) {
                Ok(WsAuthDecision::Authorized)
            } else {
                Ok(WsAuthDecision::Unauthorized)
            }
        })
    }

    fn on_connected(&self, sender: Arc<dyn WsFrameSender>) -> u64 {
        self.register_ws_connection(sender)
    }

    fn on_text_frame(
        &self,
        _connection_id: u64,
        payload: String,
    ) -> BoxFuture<'_, Result<(), SolenError>> {
        Box::pin(async move { self.handle_inbound_text_frame(payload).await })
    }

    fn on_disconnected(&self, connection_id: u64) {
        self.unregister_ws_connection(connection_id);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionExit {
    HadTraffic,
    ImmediateFailure,
}

/// Constant-time comparison of two secret tokens using `subtle::ConstantTimeEq`.
#[must_use]
pub fn constant_time_token_eq(expected: &[u8], presented: &[u8]) -> bool {
    bool::from(expected.ct_eq(presented))
}

fn extract_bearer_token(header_val: Option<&str>) -> Option<&str> {
    let raw = header_val?.trim();
    let (scheme, token) = raw.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        let trimmed = token.trim();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    None
}

fn validate_onebot_api_envelope(action: &str, body: &Value) -> Result<Value, SolenError> {
    let status = body.get("status").and_then(Value::as_str).unwrap_or("ok");
    let retcode = body.get("retcode").and_then(Value::as_i64).unwrap_or(0);
    if status == "failed" || retcode != 0 {
        return Err(SolenError::Permanent {
            component: "channels",
            detail: format!("onebot api '{action}' failed (retcode={retcode})"),
        });
    }
    Ok(body.get("data").cloned().unwrap_or(Value::Null))
}

fn render_outbound_text(blocks: &[ContentBlock]) -> String {
    let mut parts = Vec::with_capacity(blocks.len());
    for block in blocks {
        match block {
            ContentBlock::Text { text } => {
                if !text.is_empty() {
                    parts.push(text.clone());
                }
            }
            ContentBlock::QuoteRef {
                quoted_message_id,
                preview,
            } => {
                if let Some(p) = preview {
                    parts.push(format!("[quote:{quoted_message_id}] {p}"));
                }
            }
            ContentBlock::ImageRef { .. } | ContentBlock::Image { .. } => {
                parts.push("[image]".to_owned());
            }
        }
    }
    parts.join("\n")
}

/// Computes deterministic jittered exponential backoff within `[initial_ms, max_ms]`.
#[must_use]
pub fn compute_jittered_backoff(initial_ms: u64, max_ms: u64, attempt: u32) -> Duration {
    let base_floor = initial_ms.max(50);
    let ceiling = max_ms.max(base_floor);
    let exp = attempt.min(16);
    let multiplier = 1_u64.checked_shl(exp).unwrap_or(u64::MAX);
    let raw = base_floor.saturating_mul(multiplier).min(ceiling);
    // Deterministic 0..=25% positive jitter avoids thundering herd without RNG overhead.
    let jitter_span = (raw / 4).max(1);
    let jitter = u64::from(attempt.saturating_mul(37) % 100).saturating_mul(jitter_span) / 100;
    Duration::from_millis(raw.saturating_add(jitter).min(ceiling))
}

#[expect(
    clippy::disallowed_methods,
    reason = "solen_channels has no aster_forge_db dependency; reads injected TimeSource directly"
)]
fn read_now_unix(source: &dyn TimeSource) -> i64 {
    source.now().timestamp()
}

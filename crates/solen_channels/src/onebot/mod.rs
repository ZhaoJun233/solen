//! `OneBot` v11 (`NapCat`) production channel adapter: Forward WS, Reverse WS, HTTP API,
//! constant-time token auth, self-echo filtering, quote lookup, and SSRF-bounded image intake.

mod delivery;
mod envelope;
mod http;
pub mod protocol;
mod ws;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aster_forge_http::HttpClient;
use aster_forge_utils::time::TimeSource;
use solen_core::channel::ChannelKind;
use solen_core::config::{OneBotConnectionMode, OneBotV11Config};
use solen_core::content::ContentBlock;
use solen_core::error::SolenError;
use solen_core::ports::{
    BoxFuture, InboundDispatchPort, InboundMessage, MonotonicClock, ReadinessProbe,
    ReverseWsIngressPort, SecretStore, SystemMonotonicClock, WsAuthDecision, WsFrameSender,
};
use subtle::ConstantTimeEq as _;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use self::delivery::OneBotWsActionReply;
use self::protocol::{
    OneBotMessageEvent, OneBotMetaEvent, OneBotSegment, ParsedOneBotFrame,
    parse_onebot_frame_classified, unsupported_segment_placeholder,
};
use crate::media::{ImageFetchPort, ImageFetcher};

pub use self::envelope::parse_onebot_http_response;

pub use self::ws::compute_jittered_backoff;

/// Maximum characters kept in a resolved `QuoteRef` preview excerpt.
const MAX_QUOTE_PREVIEW_CHARS: usize = 240;
/// Upper bound on tracked connections for malformed-frame accounting.
const MAX_TRACKED_BAD_FRAME_CONNECTIONS: usize = 64;
/// Saturating per-connection malformed-frame counter ceiling.
const MAX_BAD_FRAME_COUNT: u32 = 1_000_000;
/// First malformed frames per connection always log before power-of-two sampling kicks in.
const BAD_FRAME_LOG_PREFIX: u32 = 3;
/// Shared overflow bucket once the bounded connection counter map is full.
const OVERFLOW_BAD_FRAME_CONN_ID: u64 = u64::MAX;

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
    /// Unix timestamp of the most recent connection or valid frame activity.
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

/// Dependencies required to instantiate [`OneBotV11Channel`].
pub struct OneBotChannelDeps {
    /// Optional dual-track secret store for resolving `access_token_ref` (`${ENV_VAR}` or DB).
    pub secret_store: Option<Arc<dyn SecretStore>>,
    /// Wall clock for the Unix timestamp exposed in metrics.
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
    monotonic: Arc<dyn MonotonicClock>,
    last_activity: Mutex<Option<Duration>>,
    image_fetcher: Arc<dyn ImageFetchPort>,
    inbound_sink: Mutex<Option<Arc<dyn InboundDispatchPort>>>,
    learned_self_id: Mutex<Option<String>>,
    active_ws: Mutex<Option<ActiveWsSlot>>,
    next_conn_id: AtomicU64,
    connected: AtomicBool,
    pending_actions: Mutex<BTreeMap<String, oneshot::Sender<OneBotWsActionReply>>>,
    bad_frames: Mutex<BTreeMap<u64, u32>>,
    bad_frame_poison_logged: AtomicBool,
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
        Self::new_with_monotonic_clock(config, deps, Arc::new(SystemMonotonicClock::new()))
    }

    /// Constructs a channel with an independent clock for heartbeat expiry.
    ///
    /// # Errors
    /// Returns the same client construction errors as [`Self::new`].
    pub fn new_with_monotonic_clock(
        config: OneBotV11Config,
        deps: OneBotChannelDeps,
        monotonic: Arc<dyn MonotonicClock>,
    ) -> Result<Self, SolenError> {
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
            monotonic,
            last_activity: Mutex::new(None),
            image_fetcher,
            inbound_sink: Mutex::new(deps.inbound_sink),
            learned_self_id: Mutex::new(initial_self_id),
            active_ws: Mutex::new(None),
            next_conn_id: AtomicU64::new(1),
            connected: AtomicBool::new(false),
            pending_actions: Mutex::new(BTreeMap::new()),
            bad_frames: Mutex::new(BTreeMap::new()),
            bad_frame_poison_logged: AtomicBool::new(false),
            metrics: OneBotMetrics::default(),
        })
    }

    /// Binds or replaces the Layer 2 inbound message sink (called at Layer 3 assembly time).
    pub fn set_inbound_sink(&self, sink: Arc<dyn InboundDispatchPort>) {
        match self.inbound_sink.lock() {
            Ok(mut guard) => *guard = Some(sink),
            Err(_lock_err) => {
                aster_forge_logging::error!("onebot inbound_sink lock poisoned during bind");
            }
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
        match self.learned_self_id.lock() {
            Ok(guard) => guard.clone(),
            Err(_lock_err) => {
                aster_forge_logging::error!("onebot learned_self_id lock poisoned");
                None
            }
        }
    }

    /// Spawns the resilient Forward `WebSocket` client loop with jittered exponential backoff,
    /// heartbeat liveness checks, bounded frame limits, and immediate cancellation shutdown.
    #[must_use]
    pub fn spawn_forward_ws(self: Arc<Self>, cancel: CancellationToken) -> JoinHandle<()> {
        tokio::spawn(async move {
            self.run_forward_ws_loop(cancel).await;
        })
    }

    /// Processes an unscoped frame from a direct caller. Socket readers must use their session ID.
    ///
    /// # Errors
    /// Returns [`SolenError`] if frame size exceeds the hard ceiling or inbound dispatch fails.
    pub async fn handle_inbound_text_frame(&self, raw: String) -> Result<(), SolenError> {
        if let Some(event) = self.route_frame(0, &raw)? {
            self.handle_message_event(event).await?;
        }
        Ok(())
    }

    fn route_frame(
        &self,
        connection_id: u64,
        raw: &str,
    ) -> Result<Option<OneBotMessageEvent>, SolenError> {
        self.route_parsed(connection_id, self.parse_frame(raw)?)
            .map(|(_, event)| event)
    }

    fn parse_frame(&self, raw: &str) -> Result<ParsedOneBotFrame, SolenError> {
        if raw.len() > self.config.max_ws_frame_bytes {
            return Err(SolenError::PolicyDenied {
                component: "channels",
                reason: "ws_frame_too_large",
            });
        }
        Ok(parse_onebot_frame_classified(raw))
    }

    // Parsing may be expensive; only the synchronous state changes need to serialize with handover.
    fn route_inbound(
        &self,
        connection_id: u64,
        raw: &str,
    ) -> Result<(bool, Option<OneBotMessageEvent>), SolenError> {
        let frame = self.parse_frame(raw)?;
        let Some(_active) = self.active_session(connection_id)? else {
            return Ok((false, None));
        };
        self.route_parsed(connection_id, frame)
    }

    // Only valid traffic extends the forward deadline and resets reconnect backoff.
    fn route_parsed(
        &self,
        connection_id: u64,
        frame: ParsedOneBotFrame,
    ) -> Result<(bool, Option<OneBotMessageEvent>), SolenError> {
        use OneBotWsActionReply::{Confirmed, DefiniteFailure, Uncertain};
        let permanent = |detail| SolenError::Permanent {
            component: "channels",
            detail,
        };
        match frame {
            ParsedOneBotFrame::Message(event) => {
                self.touch_heartbeat();
                Ok((true, Some(event)))
            }
            ParsedOneBotFrame::Meta(meta) => {
                self.touch_heartbeat();
                self.handle_meta_event(&meta);
                Ok((true, None))
            }
            ParsedOneBotFrame::ApiResponse(resp) => {
                self.touch_heartbeat();
                let echo = resp.echo.clone();
                self.resolve_pending_action(&echo, Confirmed(resp))?;
                Ok((true, None))
            }
            ParsedOneBotFrame::ApiFailure { echo, detail } => {
                self.touch_heartbeat();
                self.resolve_pending_action(&echo, DefiniteFailure(permanent(detail)))?;
                Ok((true, None))
            }
            ParsedOneBotFrame::ApiAsync { echo, detail } => {
                self.touch_heartbeat();
                self.resolve_pending_action(&echo, Uncertain(permanent(detail)))?;
                Ok((true, None))
            }
            ParsedOneBotFrame::InvalidApiResponse { echo, detail } => {
                self.record_bad_frame(connection_id, "invalid_api_envelope");
                self.resolve_pending_action(&echo, Uncertain(permanent(detail)))?;
                Ok((false, None))
            }
            ParsedOneBotFrame::NonMessage => {
                self.touch_heartbeat();
                Ok((true, None))
            }
            ParsedOneBotFrame::Malformed => {
                self.record_bad_frame(connection_id, "malformed_frame");
                Ok((false, None))
            }
        }
    }

    fn resolve_pending_action(
        &self,
        echo: &str,
        outcome: OneBotWsActionReply,
    ) -> Result<(), SolenError> {
        let mut pending =
            self.pending_actions
                .lock()
                .map_err(|_lock_err| SolenError::Internal {
                    component: "channels",
                    detail: "onebot pending_actions lock poisoned".to_owned(),
                })?;
        if let Some(waiter) = pending.remove(echo) {
            drop(waiter.send(outcome));
        }
        Ok(())
    }

    /// Bounded per-connection malformed-frame accounting with power-of-two log sampling.
    fn record_bad_frame(&self, connection_id: u64, reason: &'static str) {
        let count = match self.bad_frames.lock() {
            Ok(mut guard) => {
                let key = if guard.contains_key(&connection_id)
                    || connection_id == 0
                    || guard.len() < MAX_TRACKED_BAD_FRAME_CONNECTIONS
                {
                    connection_id
                } else {
                    OVERFLOW_BAD_FRAME_CONN_ID
                };
                let entry = guard.entry(key).or_insert(0);
                *entry = entry.saturating_add(1).min(MAX_BAD_FRAME_COUNT);
                *entry
            }
            Err(_lock_err) => {
                if !self.bad_frame_poison_logged.swap(true, Ordering::AcqRel) {
                    aster_forge_logging::error!("onebot bad_frames lock poisoned");
                }
                return;
            }
        };
        if count <= BAD_FRAME_LOG_PREFIX || count.is_power_of_two() {
            aster_forge_logging::warn!(
                connection_id = connection_id,
                bad_frame_count = count,
                reason = reason,
                "onebot malformed frame rejected without refreshing liveness"
            );
        }
    }

    fn handle_meta_event(&self, meta: &OneBotMetaEvent) {
        self.metrics.heartbeats.fetch_add(1, Ordering::AcqRel);
        if let Some(sid) = meta
            .self_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            match self.learned_self_id.lock() {
                Ok(mut guard) => *guard = Some(sid.to_owned()),
                Err(_lock_err) => {
                    aster_forge_logging::error!("onebot learned_self_id lock poisoned");
                }
            }
        }
        if meta.online == Some(false) {
            self.connected.store(false, Ordering::Release);
        } else {
            self.connected.store(true, Ordering::Release);
        }
    }

    async fn handle_message_event(&self, event: OneBotMessageEvent) -> Result<(), SolenError> {
        if !event.self_id.is_empty() {
            let mut guard =
                self.learned_self_id
                    .lock()
                    .map_err(|_lock_err| SolenError::Internal {
                        component: "channels",
                        detail: "onebot learned_self_id lock poisoned".to_owned(),
                    })?;
            if guard.is_none() {
                *guard = Some(event.self_id.clone());
            }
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
            .map_err(|_lock_err| SolenError::Internal {
                component: "channels",
                detail: "onebot inbound_sink lock poisoned".to_owned(),
            })?
            .clone();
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
        let Some(token_ref) = self.config.access_token_ref.as_deref().map(str::trim) else {
            return Ok(None);
        };
        if !solen_core::config::is_valid_secret_ref(token_ref) {
            return Err(SolenError::Permanent {
                component: "channels",
                detail: "invalid onebot access_token_ref".to_owned(),
            });
        }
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

    fn touch_heartbeat(&self) {
        let Ok(mut last) = self.last_activity.lock() else {
            aster_forge_logging::error!("onebot last_activity lock poisoned");
            return;
        };
        *last = Some(self.monotonic.now_monotonic());
        self.metrics
            .last_heartbeat_unix
            .store(crate::read_now_unix(&*self.time_source), Ordering::Release);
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
        let Ok(last) = self.last_activity.lock() else {
            return false;
        };
        last.is_some_and(|at| {
            self.monotonic.now_monotonic().saturating_sub(at)
                <= Duration::from_secs(self.config.heartbeat_timeout_secs)
        })
    }
}

impl ReverseWsIngressPort for OneBotV11Channel {
    fn prepare_text_frame(
        self: Arc<Self>,
        connection_id: u64,
        payload: String,
    ) -> Result<Option<BoxFuture<'static, Result<(), SolenError>>>, SolenError> {
        let (_, Some(event)) = self.route_inbound(connection_id, &payload)? else {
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
        connection_id: u64,
        payload: String,
    ) -> BoxFuture<'_, Result<(), SolenError>> {
        Box::pin(async move {
            if let (_, Some(event)) = self.route_inbound(connection_id, &payload)? {
                self.handle_message_event(event).await?;
            }
            Ok(())
        })
    }

    fn on_disconnected(&self, connection_id: u64) {
        self.unregister_ws_connection(connection_id);
    }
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

#[cfg(test)]
mod tests {
    mod liveness;

    use std::sync::Arc;
    use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

    use aster_forge_utils::time::TimeSource;
    use chrono::{DateTime, Utc};
    use solen_core::config::{OneBotConnectionMode, OneBotV11Config};
    use solen_core::error::SolenError;
    use solen_core::ports::WsFrameSender;

    use super::{MAX_BAD_FRAME_COUNT, OneBotChannelDeps, OneBotV11Channel};

    struct TestClock(AtomicI64, AtomicU64);

    impl solen_core::ports::MonotonicClock for TestClock {
        fn now_monotonic(&self) -> std::time::Duration {
            std::time::Duration::from_secs(self.1.load(Ordering::Acquire))
        }
    }

    impl TestClock {
        fn new(unix: i64) -> Self {
            Self(AtomicI64::new(unix), AtomicU64::new(unix.unsigned_abs()))
        }

        fn set(&self, unix: i64) {
            self.set_wall(unix);
            self.set_monotonic(unix.unsigned_abs());
        }

        fn set_monotonic(&self, seconds: u64) {
            self.1.store(seconds, Ordering::Release);
        }

        fn set_wall(&self, unix: i64) {
            self.0.store(unix, Ordering::Release);
        }
    }

    impl TimeSource for TestClock {
        fn now(&self) -> DateTime<Utc> {
            DateTime::<Utc>::from_timestamp(self.0.load(Ordering::Acquire), 0).expect("ts")
        }
    }

    struct NoopSender;

    impl WsFrameSender for NoopSender {
        fn send_text(&self, _payload: String) -> Result<(), SolenError> {
            Ok(())
        }

        fn close(&self) {}
    }

    fn build_channel(clock: Arc<TestClock>) -> OneBotV11Channel {
        OneBotV11Channel::new_with_monotonic_clock(
            OneBotV11Config {
                enabled: true,
                mode: OneBotConnectionMode::ReverseWs,
                ..OneBotV11Config::default()
            },
            OneBotChannelDeps {
                secret_store: None,
                time_source: clock.clone(),
                inbound_sink: None,
                image_fetcher: None,
            },
            clock,
        )
        .expect("channel")
    }

    #[test]
    fn malformed_events_cannot_revive_expired_reverse_ws() {
        use solen_core::ports::{ReadinessProbe as _, ReverseWsIngressPort as _};
        let clock = Arc::new(TestClock::new(100));
        let mut channel = build_channel(clock.clone());
        channel.config.heartbeat_timeout_secs = 10;
        let channel = Arc::new(channel);
        let id = channel.on_connected(Arc::new(NoopSender));
        clock.set(120);
        assert!(!channel.is_ready());
        let mut bad = 0_u32;
        for frame in [
            r#"{"post_type":""}"#,
            r#"{"post_type":"meta_event"}"#,
            r#"{"post_type":"meta_event","meta_event_type":false}"#,
            r#"{"post_type":"unknown"}"#,
            r#"{"post_type":"notice"}"#,
            r#"{"post_type":"request","request_type":" "}"#,
            r#"{"post_type":"meta_event","meta_event_type":"heartbeat","self_id":10001}"#,
            r#"{"post_type":false,"echo":"r","status":"ok","retcode":0}"#,
        ] {
            assert!(
                channel
                    .clone()
                    .prepare_text_frame(id, frame.to_owned())
                    .expect("consume")
                    .is_none()
            );
            let metrics = channel.metrics_snapshot();
            assert_eq!(
                (
                    channel.is_ready(),
                    metrics.last_heartbeat_unix,
                    metrics.heartbeats
                ),
                (false, 100, 0)
            );
            bad = bad.saturating_add(1);
            assert_eq!(
                channel.bad_frames.lock().expect("lock").get(&id),
                Some(&bad)
            );
        }
        let valid = r#"{"post_type":"meta_event","meta_event_type":"heartbeat","self_id":10001,"interval":5000,"status":{"online":true}}"#;
        assert!(
            channel
                .clone()
                .prepare_text_frame(id, valid.to_owned())
                .expect("heartbeat")
                .is_none()
        );
        let metrics = channel.metrics_snapshot();
        assert_eq!(
            (
                channel.is_ready(),
                metrics.last_heartbeat_unix,
                metrics.heartbeats
            ),
            (true, 120, 1)
        );
        assert_eq!(
            channel.bad_frames.lock().expect("lock").get(&id),
            Some(&bad)
        );
    }

    #[test]
    fn malformed_frames_never_refresh_liveness_and_count_per_connection() {
        let clock = Arc::new(TestClock::new(1_700_000_000));
        let channel = build_channel(clock.clone());
        assert_eq!(channel.metrics_snapshot().last_heartbeat_unix, 0);

        assert!(
            channel
                .route_frame(7, "{not-json")
                .expect("consumed")
                .is_none()
        );
        assert_eq!(channel.metrics_snapshot().last_heartbeat_unix, 0);
        assert!(channel.route_frame(7, "{}").expect("consumed").is_none());
        assert!(
            channel
                .route_frame(8, "not-json")
                .expect("consumed")
                .is_none()
        );
        let counts = channel.bad_frames.lock().expect("lock");
        assert_eq!(counts.get(&7).copied(), Some(2));
        assert_eq!(counts.get(&8).copied(), Some(1));
        drop(counts);

        clock.set(1_700_000_010);
        let heartbeat = r#"{"post_type":"meta_event","meta_event_type":"heartbeat","self_id":10000,"interval":5000,"status":{"online":true}}"#;
        assert!(
            channel
                .route_frame(7, heartbeat)
                .expect("heartbeat")
                .is_none()
        );
        assert_eq!(
            channel.metrics_snapshot().last_heartbeat_unix,
            1_700_000_010
        );
        assert_eq!(channel.metrics_snapshot().heartbeats, 1);

        clock.set(1_700_000_020);
        let notice = r#"{"post_type":"notice","notice_type":"group_increase","self_id":10000,"group_id":10001,"user_id":10002,"operator_id":10003,"sub_type":"approve"}"#;
        assert!(channel.route_frame(7, notice).expect("notice").is_none());
        assert_eq!(
            channel.metrics_snapshot().last_heartbeat_unix,
            1_700_000_020
        );

        clock.set(1_700_000_025);
        assert!(
            channel
                .route_frame(7, r#"{"echo":"req","status":"failed","retcode":1404}"#)
                .expect("api failure consumed")
                .is_none()
        );
        assert_eq!(
            channel.metrics_snapshot().last_heartbeat_unix,
            1_700_000_025
        );

        clock.set(1_700_000_030);
        assert!(
            channel
                .route_frame(7, r#"{"echo":"req","status":"ok"}"#)
                .expect("invalid envelope consumed")
                .is_none()
        );
        assert_eq!(
            channel.metrics_snapshot().last_heartbeat_unix,
            1_700_000_025
        );
        let counts = channel.bad_frames.lock().expect("lock");
        assert_eq!(counts.get(&7).copied(), Some(3));
    }

    #[test]
    fn bad_frame_tracker_is_bounded_and_cleaned_on_disconnect() {
        let clock = Arc::new(TestClock::new(1_700_000_000));
        let channel = build_channel(clock);
        let conn_id = channel.register_ws_connection(Arc::new(NoopSender));
        assert_eq!(conn_id, 1);
        channel.record_bad_frame(conn_id, "malformed_frame");
        assert_eq!(
            channel
                .bad_frames
                .lock()
                .expect("lock")
                .get(&conn_id)
                .copied(),
            Some(1)
        );

        channel
            .bad_frames
            .lock()
            .expect("lock")
            .insert(42, MAX_BAD_FRAME_COUNT);
        channel.record_bad_frame(42, "malformed_frame");
        assert_eq!(
            channel.bad_frames.lock().expect("lock").get(&42).copied(),
            Some(MAX_BAD_FRAME_COUNT)
        );

        for conn in 1..=80 {
            channel.record_bad_frame(conn, "malformed_frame");
        }
        let map_len = channel.bad_frames.lock().expect("lock").len();
        assert!(
            map_len <= 66,
            "bounded tracker must collapse overflow connections"
        );

        channel.unregister_ws_connection(conn_id);
        assert_eq!(
            channel
                .bad_frames
                .lock()
                .expect("lock")
                .get(&conn_id)
                .copied(),
            None
        );
        assert!(!channel.metrics_snapshot().connected);
    }
}

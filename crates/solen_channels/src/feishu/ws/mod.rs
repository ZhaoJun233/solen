//! Feishu official long-connection (`WebSocket`) protocol stack (M7).
//!
//! Lifecycle: `POST` the validated `/callback/ws/endpoint` discovery URL with `AppID`/`AppSecret`
//! (HTTP `2xx` **and** business `code == 0` required), validate the signed `wss://` URL under an
//! independent security policy (trusted host, public resolved addresses, TLS hostname, verbatim
//! query, no redirects), then run an application-level binary `pbbp2` session:
//!
//! * binary Ping control frames carry the discovery `service_id`; Pong payloads update the live
//!   `PingInterval` / `ReconnectCount` / `ReconnectInterval` / `ReconnectNonce` configuration;
//! * fragmented event frames are reassembled with bounded memory and a total wait deadline;
//! * complete events are dispatched to [`FeishuWsEventHandler`] and answered with a binary JSON
//!   ACK (`200` or `500`) that preserves the completing frame metadata and routing headers and
//!   appends `biz_rt` milliseconds within `ws_ack_timeout_ms` (`<= 3s`, reserving write margin);
//! * every connection attempt has its own generation and outbound channel so stale tasks from a
//!   dropped connection can never write into a newer generation;
//! * cancellation aborts all handler tasks and returns with zero residual background work.
//!
//! Production builds expose no environment variable, config flag or connector override; local
//! loopback injection is limited to tests and the test-support feature.

mod client;
mod fragment;
mod security;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_resilience;
#[cfg(test)]
mod tests_support;

use aster_forge_utils::time::TimeSource;
use serde_json::Value;
use solen_core::config::{
    FEISHU_MAX_ACK_TIMEOUT_MS, FeishuConfig, FeishuConnectionMode, MAX_CHANNEL_FRAME_BYTES,
};
use solen_core::error::SolenError;
use solen_core::ports::{BoxFuture, SecretStore};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub use super::pbbp2::{Frame, Header};

/// Server-delivered long-connection tuning (`Pong` payload / discovery `ClientConfig`).
///
/// `reconnect_count < 0` retries without bound, `0` disables reconnection and `> 0` bounds the
/// number of reconnect attempts. Intervals are in seconds; `reconnect_nonce_secs` adds a
/// deterministic jitter of `0..=ReconnectNonce` seconds on top of `reconnect_interval_secs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientConfig {
    /// Application-level binary Ping interval in seconds.
    pub ping_interval_secs: u64,
    /// Reconnect budget semantics (`< 0` infinite, `0` none, `> 0` bounded).
    pub reconnect_count: i64,
    /// Base reconnection delay in seconds.
    pub reconnect_interval_secs: u64,
    /// Maximum reconnection jitter in seconds.
    pub reconnect_nonce_secs: u64,
}

/// Result returned by [`FeishuWsEventHandler`] and serialized into the binary event ACK payload.
#[derive(Debug, Clone, PartialEq)]
pub struct FeishuWsAck {
    /// Result code sent to Feishu (`200` success, `500` failure).
    pub code: u16,
    /// Response headers serialized into the ACK JSON `headers` object.
    pub headers: Vec<Header>,
    /// JSON `data` field of the ACK payload (`Value::Null` when unset).
    pub data: Value,
}

impl FeishuWsAck {
    /// Successful ACK (`code: 200`).
    #[must_use]
    pub fn ok() -> Self {
        Self {
            code: 200,
            headers: Vec::new(),
            data: Value::Null,
        }
    }

    /// Failure ACK (`code: 500`).
    #[must_use]
    pub fn failure() -> Self {
        Self {
            code: 500,
            headers: Vec::new(),
            data: Value::Null,
        }
    }

    /// Appends a response header to the ACK JSON `headers` object.
    #[must_use]
    pub fn with_header(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push(Header::new(key, value));
        self
    }

    /// Sets the ACK JSON `data` field.
    #[must_use]
    pub fn with_data(mut self, data: Value) -> Self {
        self.data = data;
        self
    }

    /// Returns `true` when this ACK reports success (`code == 200`).
    #[must_use]
    pub const fn is_success(&self) -> bool {
        self.code == 200
    }
}

/// Reassembled inbound event handed to the shared admission callback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeishuWsEvent {
    /// Completing frame with original metadata/headers and the full reassembled payload.
    pub frame: Frame,
}

impl FeishuWsEvent {
    /// Looks up a routing header on the completed frame.
    #[must_use]
    pub fn header(&self, key: &str) -> Option<&str> {
        self.frame.header(key)
    }

    /// Returns the reassembled payload bytes (empty when absent).
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        self.frame.payload.as_deref().unwrap_or_default()
    }

    /// Parses the payload as a duplicate-key-rejecting JSON object for shared admission.
    #[must_use]
    pub fn payload_json(&self) -> Option<Value> {
        super::crypto::object(self.payload())
    }
}

/// Async handler invoked once per complete event frame.
///
/// Implementations perform shared admission (`feishu/mod.rs` / `solen_server`) and return `200`
/// for accepted, duplicate or explicitly ignored events and `500` when busy, closing, storage
/// failed or processing exceeded the deadline. The engine never waits for the LLM here.
pub trait FeishuWsEventHandler: Send + Sync {
    /// Handles one complete event and returns the ACK to serialize.
    fn handle_event(&self, event: FeishuWsEvent) -> BoxFuture<'_, FeishuWsAck>;
}

/// Live runtime services required by [`FeishuWs`].
pub struct FeishuWsDeps {
    /// Secret store resolving `app_secret_ref` on each discovery attempt.
    pub secrets: Arc<dyn SecretStore>,
    /// Injected clock used only to seed reconnect jitter.
    pub clock: Arc<dyn TimeSource>,
    /// Shared inbound admission callback.
    pub handler: Arc<dyn FeishuWsEventHandler>,
}

/// Observable long-connection counters for readiness reporting and tests.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FeishuWsMetrics {
    /// Most recent connection generation identifier.
    pub generation: u64,
    /// Successful WebSocket handshakes.
    pub connections: u64,
    /// Reconnect attempts scheduled.
    pub reconnects: u64,
    /// Application-level Ping frames sent.
    pub pings_sent: u64,
    /// Valid Pong control frames received.
    pub pongs_received: u64,
    /// Complete events dispatched to the handler.
    pub events_completed: u64,
    /// Rejected fragments or malformed data frames.
    pub fragments_rejected: u64,
    /// ACK frames reporting `200`.
    pub acks_ok: u64,
    /// ACK frames reporting `500`.
    pub acks_failed: u64,
    /// Handler deadlines that expired and were answered with `500`.
    pub ack_timeouts: u64,
    /// Frames that failed protobuf decoding.
    pub bad_frames: u64,
    /// `ReconnectCount` budget was exhausted and the loop stopped.
    pub reconnect_exhausted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LiveState {
    pub config: ClientConfig,
    pub from_server: bool,
}

pub(crate) struct SharedState {
    pub ready_generation: AtomicU64,
    pub generation: AtomicU64,
    pub connections: AtomicU64,
    pub reconnects: AtomicU64,
    pub pings_sent: AtomicU64,
    pub pongs_received: AtomicU64,
    pub events_completed: AtomicU64,
    pub fragments_rejected: AtomicU64,
    pub acks_ok: AtomicU64,
    pub acks_failed: AtomicU64,
    pub ack_timeouts: AtomicU64,
    pub bad_frames: AtomicU64,
    pub reconnect_exhausted: AtomicBool,
    initial: LiveState,
    live: Mutex<LiveState>,
}

impl SharedState {
    fn new(initial: ClientConfig) -> Self {
        let initial = LiveState {
            config: initial,
            from_server: false,
        };
        Self {
            ready_generation: AtomicU64::new(0),
            generation: AtomicU64::new(0),
            connections: AtomicU64::new(0),
            reconnects: AtomicU64::new(0),
            pings_sent: AtomicU64::new(0),
            pongs_received: AtomicU64::new(0),
            events_completed: AtomicU64::new(0),
            fragments_rejected: AtomicU64::new(0),
            acks_ok: AtomicU64::new(0),
            acks_failed: AtomicU64::new(0),
            ack_timeouts: AtomicU64::new(0),
            bad_frames: AtomicU64::new(0),
            reconnect_exhausted: AtomicBool::new(false),
            initial,
            live: Mutex::new(initial),
        }
    }

    pub(crate) fn live(&self) -> LiveState {
        self.live.lock().map_or(self.initial, |guard| *guard)
    }

    pub(crate) fn set_server_config(&self, config: ClientConfig) {
        if let Ok(mut guard) = self.live.lock() {
            *guard = LiveState {
                config,
                from_server: true,
            };
        }
    }

    pub(crate) fn update_live_config(&self, config: ClientConfig) {
        if let Ok(mut guard) = self.live.lock() {
            *guard = LiveState {
                config,
                from_server: true,
            };
        }
    }
}

/// Feishu official long-connection client with generation-isolated sessions.
pub struct FeishuWs {
    config: FeishuConfig,
    deps: FeishuWsDeps,
    policy: security::NetworkPolicy,
    endpoint_url: String,
    app_id: String,
    secret_ref: String,
    state: Arc<SharedState>,
}

impl std::fmt::Debug for FeishuWs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FeishuWs")
            .field("endpoint_url_present", &!self.endpoint_url.is_empty())
            .field("ready", &self.is_ready())
            .finish_non_exhaustive()
    }
}

impl FeishuWsEventHandler for super::FeishuChannel {
    fn handle_event(&self, event: FeishuWsEvent) -> BoxFuture<'_, FeishuWsAck> {
        Box::pin(async move {
            let result = match event
                .payload_json()
                .filter(|value| self.matches_application(value))
            {
                Some(payload) => self.admit_event(&payload).await,
                None => Err(super::EventRejection::Malformed),
            };
            match result {
                Ok(_) => FeishuWsAck::ok(),
                Err(super::EventRejection::Retryable) => FeishuWsAck::failure(),
                Err(super::EventRejection::Malformed) => {
                    // Redelivery cannot repair invalid JSON.
                    aster_forge_logging::warn!("feishu_ws_malformed_payload");
                    FeishuWsAck::ok()
                }
            }
        })
    }
}

impl FeishuWs {
    /// # Errors
    /// Rejects invalid long-connection credentials or discovery policy before startup.
    pub fn for_channel(channel: &Arc<super::FeishuChannel>) -> Result<Self, SolenError> {
        let deps = FeishuWsDeps {
            secrets: channel.deps.secrets.clone(),
            clock: channel.deps.clock.clone(),
            handler: channel.clone(),
        };
        #[cfg(any(test, feature = "test-support"))]
        if let Some(api) = &channel.synthetic {
            let port = api
                .discovery_port()
                .ok_or_else(|| denied("missing_mock_endpoint"))?;
            let mut config = channel.config.clone();
            config.ws_endpoint_url = Some(format!("http://127.0.0.1:{port}/callback/ws/endpoint"));
            return Self::new_for_loopback_test(config, deps);
        }
        Self::new(channel.config.clone(), deps)
    }

    /// Builds a production long-connection client; rejects non-long-connection configs and unsafe
    /// endpoint origins Fail-Closed.
    ///
    /// # Errors
    /// Returns [`SolenError::PolicyDenied`] when credentials, bounds or endpoints are invalid.
    pub fn new(config: FeishuConfig, deps: FeishuWsDeps) -> Result<Self, SolenError> {
        let policy = if config.allow_custom_endpoints {
            security::NetworkPolicy::production_custom()
        } else {
            security::NetworkPolicy::production()
        };
        Self::with_policy(config, deps, policy)
    }

    /// Test-only loopback policy constructor; compiled out of production builds.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn new_for_loopback_test(
        config: FeishuConfig,
        deps: FeishuWsDeps,
    ) -> Result<Self, SolenError> {
        Self::with_policy(config, deps, security::NetworkPolicy::loopback_for_test())
    }

    fn with_policy(
        config: FeishuConfig,
        deps: FeishuWsDeps,
        policy: security::NetworkPolicy,
    ) -> Result<Self, SolenError> {
        let (app_id, secret_ref) = validate_config(&config)?;
        let endpoint_url = security::resolve_endpoint_url(&config, policy)?;
        let state = Arc::new(SharedState::new(initial_client_config(&config)));
        Ok(Self {
            config,
            deps,
            policy,
            endpoint_url,
            app_id,
            secret_ref,
            state,
        })
    }

    /// Spawns the long-connection loop; await the returned handle to observe zero residual work
    /// after `cancel` fires.
    #[must_use]
    pub fn spawn(self: &Arc<Self>, cancel: CancellationToken) -> JoinHandle<()> {
        let client = Arc::clone(self);
        tokio::spawn(async move { client.run(cancel).await })
    }

    /// Returns `true` while a current-generation session has completed its handshake.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.state.ready_generation.load(Ordering::Acquire) != 0
    }

    /// Returns a snapshot of connection and event counters.
    #[must_use]
    pub fn metrics_snapshot(&self) -> FeishuWsMetrics {
        let state = &self.state;
        FeishuWsMetrics {
            generation: state.generation.load(Ordering::Acquire),
            connections: state.connections.load(Ordering::Acquire),
            reconnects: state.reconnects.load(Ordering::Acquire),
            pings_sent: state.pings_sent.load(Ordering::Acquire),
            pongs_received: state.pongs_received.load(Ordering::Acquire),
            events_completed: state.events_completed.load(Ordering::Acquire),
            fragments_rejected: state.fragments_rejected.load(Ordering::Acquire),
            acks_ok: state.acks_ok.load(Ordering::Acquire),
            acks_failed: state.acks_failed.load(Ordering::Acquire),
            ack_timeouts: state.ack_timeouts.load(Ordering::Acquire),
            bad_frames: state.bad_frames.load(Ordering::Acquire),
            reconnect_exhausted: state.reconnect_exhausted.load(Ordering::Acquire),
        }
    }

    /// Runs the discovery/connect/session loop on the current task until cancelled or the server
    /// `ReconnectCount` budget is exhausted.
    pub async fn run(self: Arc<Self>, cancel: CancellationToken) {
        let mut generation = 0_u64;
        let mut attempt = 0_u32;
        let mut budget = ReconnectBudget::default();
        loop {
            if cancel.is_cancelled() {
                break;
            }
            self.state.generation.store(generation, Ordering::Release);
            let outcome = self.run_generation(generation, &cancel).await;
            if outcome.cancelled || cancel.is_cancelled() {
                break;
            }
            generation = generation.saturating_add(1);
            if outcome.established {
                attempt = 0;
            } else {
                attempt = attempt.saturating_add(1);
            }
            let live = self.state.live();
            if !budget.allow(live.config.reconnect_count) {
                self.state
                    .reconnect_exhausted
                    .store(true, Ordering::Release);
                aster_forge_logging::warn!(generation, "feishu_ws_reconnect_exhausted");
                break;
            }
            self.state.reconnects.fetch_add(1, Ordering::AcqRel);
            let delay = if live.from_server {
                let unix = crate::read_now_unix(self.deps.clock.as_ref());
                let seed = u64::try_from(unix)
                    .unwrap_or(0)
                    .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                    .wrapping_add(generation)
                    .wrapping_add(u64::from(attempt));
                security::reconnect_delay(&live.config, seed)
            } else {
                crate::compute_jittered_backoff(
                    self.config.ws_reconnect_initial_ms,
                    self.config.ws_reconnect_max_ms,
                    attempt,
                )
            };
            let delay_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
            aster_forge_logging::warn!(generation, delay_ms, "feishu_ws_reconnecting");
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                () = tokio::time::sleep(delay) => {}
            }
        }
        self.state.ready_generation.store(0, Ordering::Release);
        aster_forge_logging::info!("feishu_ws_stopped");
    }

    async fn run_generation(
        self: &Arc<Self>,
        generation: u64,
        cancel: &CancellationToken,
    ) -> client::SessionOutcome {
        let grant = match self.fetch_endpoint_grant(cancel).await {
            Ok(grant) => grant,
            Err(SolenError::Cancelled { .. }) => return client::SessionOutcome::cancelled(),
            Err(error) => {
                aster_forge_logging::warn!(
                    generation,
                    error_kind = error.kind().as_str(),
                    "feishu_ws_endpoint_grant_failed"
                );
                return client::SessionOutcome::failed();
            }
        };
        self.state.set_server_config(grant.client_config);
        client::run_session(self, grant, generation, cancel).await
    }

    pub(crate) async fn fetch_endpoint_grant(
        &self,
        cancel: &CancellationToken,
    ) -> Result<security::EndpointGrant, SolenError> {
        let secret =
            security::resolve_app_secret(self.deps.secrets.as_ref(), &self.secret_ref, cancel)
                .await?;
        let defaults = self.state.live().config;
        security::fetch_endpoint_grant(
            &self.endpoint_url,
            &self.app_id,
            &secret,
            &self.config,
            self.policy,
            defaults,
            cancel,
        )
        .await
    }
}

#[derive(Default)]
struct ReconnectBudget {
    seen_count: Option<i64>,
    remaining: Option<i64>,
}

impl ReconnectBudget {
    fn allow(&mut self, configured: i64) -> bool {
        if self.seen_count != Some(configured) {
            self.seen_count = Some(configured);
            self.remaining = Some(configured);
        }
        match self.remaining {
            Some(count) if count > 0 => {
                self.remaining = count.checked_sub(1);
                true
            }
            Some(0) => false,
            _ => true,
        }
    }
}

fn denied(reason: &'static str) -> SolenError {
    SolenError::PolicyDenied {
        component: "feishu",
        reason,
    }
}

fn validate_config(config: &FeishuConfig) -> Result<(String, String), SolenError> {
    if config.mode != FeishuConnectionMode::LongConnection {
        return Err(denied("feishu_ws_mode_required"));
    }
    let app_id = config
        .app_id
        .as_deref()
        .filter(|id| super::protocol::safe(id))
        .ok_or_else(|| denied("feishu_ws_app_id_invalid"))?
        .to_owned();
    let secret_ref = config
        .app_secret_ref
        .as_deref()
        .filter(|reference| {
            !reference.is_empty()
                && reference.trim() == *reference
                && reference.len() <= 256
                && !reference.chars().any(char::is_control)
        })
        .ok_or_else(|| denied("feishu_ws_secret_ref_invalid"))?
        .to_owned();
    let valid = (500..=60_000).contains(&config.ws_connect_timeout_ms)
        && (4_096..=MAX_CHANNEL_FRAME_BYTES).contains(&config.ws_max_frame_bytes)
        && (4_096..=MAX_CHANNEL_FRAME_BYTES).contains(&config.ws_max_message_bytes)
        && config.ws_max_message_bytes >= config.ws_max_frame_bytes
        && (5..=300).contains(&config.ws_ping_interval_secs)
        && (1..=60).contains(&config.ws_pong_timeout_secs)
        && (500..=FEISHU_MAX_ACK_TIMEOUT_MS).contains(&config.ws_ack_timeout_ms)
        && config.ws_reconnect_initial_ms >= 50
        && config.ws_reconnect_max_ms >= config.ws_reconnect_initial_ms;
    if !valid {
        return Err(denied("feishu_ws_config_invalid"));
    }
    Ok((app_id, secret_ref))
}

fn initial_client_config(config: &FeishuConfig) -> ClientConfig {
    let interval = config
        .ws_reconnect_initial_ms
        .checked_add(999)
        .and_then(|ms| ms.checked_div(1_000))
        .unwrap_or(1)
        .max(1);
    ClientConfig {
        ping_interval_secs: config.ws_ping_interval_secs,
        reconnect_count: -1,
        reconnect_interval_secs: interval,
        reconnect_nonce_secs: 0,
    }
}

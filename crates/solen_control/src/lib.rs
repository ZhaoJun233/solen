//! Layer 2 headless HTTP control plane built on Axum 0.8 and `aster_forge_observability`.
//!
//! Provides `/healthz`, `/readyz` (aggregating live subsystem [`ReadinessProbe`]s), `/metrics`,
//! and the Fail-Closed `/web/assets/*` 404 `Cache-Control: no-store` anti-CDN-poisoning guardrail.
//! The optional `web-ui` feature embeds a validated `frontend/dist` under `/ui/` and `/web/assets/*`.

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

mod api;
mod auth;
mod error;
mod input;
pub mod openapi;
#[cfg(feature = "web-ui")]
mod web_ui;
mod webhook;
pub use openapi::ROUTE_MANIFEST;
use solen_core::ports::{ControlAdminPort, ControlAuthPort, MetricsAuthMode};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use aster_forge_metrics::MetricsProvider;
use aster_forge_utils::time::TimeSource;
use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use futures_util::{SinkExt as _, StreamExt as _};
use serde::{Deserialize, Serialize};
use solen_core::DAEMON_NAME;
use solen_core::error::SolenError;
use solen_core::ports::{ReadinessProbe, ReverseWsIngressPort, WsAuthDecision, WsFrameSender};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tower_http::compression::CompressionLayer;

/// Bounded per-connection outbound text frame queue for reverse `WebSocket` sessions.
const REVERSE_WS_OUTBOUND_QUEUE: usize = 64;

/// Shared state injected into the Axum control-plane router.
#[derive(Clone)]
pub struct ControlPlaneState {
    version: &'static str,
    time_source: Arc<dyn TimeSource>,
    ready: Arc<AtomicBool>,
    probes: Arc<Vec<Arc<dyn ReadinessProbe>>>,
    admin: Option<Arc<dyn ControlAdminPort>>,
    auth: Option<Arc<dyn ControlAuthPort>>,
    metrics_auth_mode: MetricsAuthMode,
    max_api_body_bytes: usize,
    reverse_ws: Option<Arc<dyn ReverseWsIngressPort>>,
    webhooks: Vec<Arc<dyn solen_core::ports::WebhookIngressPort>>,
    webhook_concurrency: Arc<tokio::sync::Semaphore>,
    webhook_inflight_body_bytes: Arc<tokio::sync::Semaphore>,
    sessions: tokio::sync::watch::Sender<()>,
    shutdown_token: CancellationToken,
}

impl ControlPlaneState {
    /// Creates a new [`ControlPlaneState`] with an explicit [`TimeSource`].
    #[must_use]
    pub fn new(version: &'static str, time_source: Arc<dyn TimeSource>) -> Self {
        Self::with_probes(version, time_source, Vec::new())
    }

    /// Creates a new [`ControlPlaneState`] aggregating live subsystem [`ReadinessProbe`]s.
    #[must_use]
    pub fn with_probes(
        version: &'static str,
        time_source: Arc<dyn TimeSource>,
        probes: Vec<Arc<dyn ReadinessProbe>>,
    ) -> Self {
        Self {
            version,
            time_source,
            ready: Arc::new(AtomicBool::new(true)),
            probes: Arc::new(probes),
            auth: None,
            admin: None,
            metrics_auth_mode: MetricsAuthMode::Public,
            max_api_body_bytes: solen_core::config::DEFAULT_MAX_API_BODY_BYTES,
            reverse_ws: None,
            webhooks: Vec::new(),
            webhook_concurrency: Arc::new(tokio::sync::Semaphore::new(64)),
            webhook_inflight_body_bytes: Arc::new(tokio::sync::Semaphore::new(8_388_608)),
            sessions: tokio::sync::watch::channel(()).0,
            shutdown_token: CancellationToken::new(),
        }
    }

    /// Attach the administrative facade independently of the credential snapshot.
    #[must_use]
    pub fn with_control_admin(mut self, admin: Arc<dyn ControlAdminPort>) -> Self {
        self.admin = Some(admin);
        self
    }

    /// Configure the immutable bearer verifier and independent metrics policy.
    #[must_use]
    pub fn with_control_auth(
        mut self,
        auth: Arc<dyn ControlAuthPort>,
        mode: MetricsAuthMode,
        max_api_body_bytes: usize,
    ) -> Self {
        self.auth = Some(auth);
        self.metrics_auth_mode = mode;
        self.max_api_body_bytes = max_api_body_bytes;
        self
    }

    /// Attaches a token-authenticated reverse `WebSocket` ingress port (for example `OneBot` v11).
    #[must_use]
    pub fn with_reverse_ws(mut self, port: Arc<dyn ReverseWsIngressPort>) -> Self {
        self.reverse_ws = Some(port);
        self
    }

    /// Binds a shared graceful-shutdown token so active reverse `WebSocket` sessions close cleanly.
    #[must_use]
    pub fn with_shutdown_token(mut self, shutdown_token: CancellationToken) -> Self {
        self.shutdown_token = shutdown_token;
        self
    }

    /// Register a configured, enabled callback separately from the control API.
    /// # Errors
    /// Rejects reserved or conflicting paths before Axum registration.
    pub fn with_webhook(
        mut self,
        port: Arc<dyn solen_core::ports::WebhookIngressPort>,
    ) -> Result<Self, solen_core::config::ConfigError> {
        let path = port.mount_path();
        solen_core::config::validate_channel_mount_path(path)?;
        #[cfg(feature = "web-ui")]
        if web_ui_mount_conflict(path) {
            return Err(solen_core::config::ConfigError::InvalidChannelSetting {
                detail: "webhook mount conflicts with embedded web UI".into(),
            });
        }
        if self.webhooks.iter().any(|p| p.mount_path() == path)
            || self
                .reverse_ws
                .as_ref()
                .is_some_and(|p| p.mount_path() == path)
        {
            return Err(solen_core::config::ConfigError::InvalidChannelSetting {
                detail: "duplicate webhook mount".into(),
            });
        }
        self.webhooks.push(port);
        Ok(self)
    }
    /// Stop body reads before waiting for short commits and upgraded sockets.
    pub fn stop_channel_ingress(&self) {
        self.mark_ready(ReadinessState::NotReady);
        self.shutdown_token.cancel();
    }
    /// Wait for the last supervised short commit or socket handler.
    pub async fn drain_channel_ingress(&self) {
        self.stop_channel_ingress();
        self.sessions.closed().await;
    }
    /// Compatibility wrapper for reverse socket callers.
    pub async fn drain_reverse_ws(&self) {
        self.drain_channel_ingress().await;
    }

    /// Updates the top-level operational readiness gate (for example during graceful shutdown).
    pub fn mark_ready(&self, status: ReadinessState) {
        let value = match status {
            ReadinessState::Ready => true,
            ReadinessState::NotReady => false,
        };
        self.ready.store(value, Ordering::Release);
    }

    /// Evaluates top-level readiness AND every registered subsystem [`ReadinessProbe`].
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire) && self.probes.iter().all(|probe| probe.is_ready())
    }

    /// Returns per-component readiness states keyed by [`ReadinessProbe::component_name`].
    #[must_use]
    pub fn component_readiness(&self) -> BTreeMap<&'static str, bool> {
        let mut map = BTreeMap::new();
        for probe in self.probes.iter() {
            map.insert(probe.component_name(), probe.is_ready());
        }
        map
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "solen_control has no aster_forge_db dependency; reads injected TimeSource directly"
    )]
    fn now_unix(&self) -> i64 {
        self.time_source.now().timestamp()
    }
}

/// Explicit readiness enum avoiding boolean parameters (`max-fn-params-bools = 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadinessState {
    /// All required subsystems are ready.
    Ready,
    /// One or more required subsystems are unavailable or shutting down.
    NotReady,
}

#[derive(Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
    service: &'static str,
    version: &'static str,
    timestamp_unix: i64,
}

#[derive(Debug, Serialize)]
struct ReadyResponse {
    status: &'static str,
    service: &'static str,
    version: &'static str,
    timestamp_unix: i64,
    components: BTreeMap<&'static str, bool>,
}

/// Returns `true` when a custom channel mount path collides with an embedded web UI route.
#[must_use]
pub fn web_ui_mount_conflict(path: &str) -> bool {
    path == "/ui"
        || path == "/ui/"
        || path.starts_with("/ui/")
        || path == "/web/assets"
        || path.starts_with("/web/assets/")
}

/// Builds the Axum control-plane router with observability endpoints, optional authenticated
/// reverse `WebSocket` channel ingress, and strict cache headers.
pub fn build_router(state: ControlPlaneState, metrics: MetricsProvider) -> Router {
    let metrics_router =
        aster_forge_observability::axum::prometheus_router("/metrics").layer(Extension(metrics));

    let metrics_router = match state.metrics_auth_mode {
        MetricsAuthMode::Public => metrics_router,
        MetricsAuthMode::RequireBearer => metrics_router.layer(
            axum::middleware::from_fn_with_state(state.clone(), auth::require_control_bearer),
        ),
    };
    let mut router = Router::new();
    #[cfg(not(feature = "web-ui"))]
    {
        router = router
            .route("/web/assets", get(missing_web_asset))
            .route("/web/assets/", get(missing_web_asset))
            .route("/web/assets/{*path}", get(missing_web_asset));
    }
    for route in ROUTE_MANIFEST.iter().filter(|route| route.public()) {
        router = router.route(
            route.path,
            if route.operation == openapi::Operation::Health {
                get(healthz)
            } else {
                get(readyz)
            },
        );
    }

    if let Some(ws_port) = state.reverse_ws.as_ref() {
        let mount_path = ws_port.mount_path().to_owned();
        router = router.route(&mount_path, get(reverse_ws_upgrade));
    }

    let core = router
        .merge(webhook::webhook_router(&state))
        .merge(api::router(&state))
        .fallback(api::missing)
        .with_state(state)
        .merge(metrics_router)
        .layer(CompressionLayer::new());
    #[cfg(feature = "web-ui")]
    {
        // Merged after the compression layer so embedded assets negotiate gzip themselves.
        core.merge(web_ui::router())
    }
    #[cfg(not(feature = "web-ui"))]
    {
        core
    }
}

#[derive(Deserialize)]
struct ReverseWsQuery {
    #[serde(default)]
    access_token: Option<String>,
}

struct AxumWsFrameSender {
    tx: mpsc::Sender<String>,
    close_cancel: CancellationToken,
}

impl WsFrameSender for AxumWsFrameSender {
    fn send_text(&self, payload: String) -> Result<(), SolenError> {
        self.tx
            .try_send(payload)
            .map_err(|_err| SolenError::Transient {
                component: "control",
                detail: "reverse websocket outbound queue full or closed".to_owned(),
            })
    }

    fn close(&self) {
        self.close_cancel.cancel();
    }
}

async fn reverse_ws_upgrade(
    State(state): State<ControlPlaneState>,
    headers: HeaderMap,
    Query(query): Query<ReverseWsQuery>,
    ws: WebSocketUpgrade,
) -> Response {
    let Some(port) = state.reverse_ws.as_ref().map(Arc::clone) else {
        return no_store_response(StatusCode::NOT_FOUND, "not found");
    };
    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    // Register before the first yield, including authorization and the Axum upgrade handoff.
    let lease = state.sessions.subscribe();
    let Some(decision) = state
        .shutdown_token
        .run_until_cancelled(port.authorize(auth_header, query.access_token.as_deref()))
        .await
    else {
        return no_store_response(StatusCode::SERVICE_UNAVAILABLE, "shutting down");
    };
    if !matches!(decision, Ok(WsAuthDecision::Authorized)) {
        return no_store_response(StatusCode::UNAUTHORIZED, "unauthorized");
    }

    let max_bytes = port.max_frame_bytes();
    let shutdown = state.shutdown_token.clone();
    ws.max_frame_size(max_bytes)
        .max_message_size(max_bytes)
        .on_upgrade(move |socket| async move {
            drive_reverse_ws_session(socket, port, max_bytes, shutdown).await;
            drop(lease);
        })
}

async fn drive_reverse_ws_session(
    socket: WebSocket,
    port: Arc<dyn ReverseWsIngressPort>,
    max_bytes: usize,
    shutdown: CancellationToken,
) {
    let (mut ws_sink, mut ws_read) = socket.split();
    let (out_tx, mut out_rx) = mpsc::channel::<String>(REVERSE_WS_OUTBOUND_QUEUE);
    let session_cancel = shutdown.child_token();
    let sender = Arc::new(AxumWsFrameSender {
        tx: out_tx,
        close_cancel: session_cancel.clone(),
    });
    let conn_id = port.on_connected(sender);
    let mut inbound = tokio::task::JoinSet::new();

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
            maybe_in = ws_read.next() => {
                let Some(Ok(frame)) = maybe_in else {
                    break;
                };
                match frame {
                    WsMessage::Text(text) => {
                        if text.len() > max_bytes {
                            aster_forge_logging::warn!("reverse websocket frame exceeded hard byte limit; closing");
                            break;
                        }
                        match Arc::clone(&port).prepare_text_frame(conn_id, text.to_string()) {
                            Ok(Some(work)) if inbound.len() < solen_core::ports::MAX_WS_INBOUND_TASKS => {
                                inbound.spawn(async move {
                                    if let Err(err) = work.await {
                                        aster_forge_logging::warn!(error_kind = err.kind().as_str(), "reverse websocket dispatch failed");
                                    }
                                });
                            }
                            Ok(Some(_)) => aster_forge_logging::warn!("reverse websocket inbound capacity exceeded; dropping message"),
                            Ok(None) => {}
                            Err(err) => aster_forge_logging::warn!(error_kind = err.kind().as_str(), "invalid reverse websocket frame"),
                        }
                    }
                    WsMessage::Ping(data) => {
                        if !matches!(session_cancel.run_until_cancelled(ws_sink.send(WsMessage::Pong(data))).await, Some(Ok(()))) {
                            break;
                        }
                    }
                    WsMessage::Close(_) => break,
                    WsMessage::Pong(_) | WsMessage::Binary(_) => {}
                }
            }
        }
    }

    inbound.shutdown().await;
    port.on_disconnected(conn_id);
}

async fn healthz(State(state): State<ControlPlaneState>) -> Response {
    let payload = HealthResponse {
        status: "ok",
        service: DAEMON_NAME,
        version: state.version,
        timestamp_unix: state.now_unix(),
    };
    no_store_response(StatusCode::OK, Json(payload))
}

async fn readyz(State(state): State<ControlPlaneState>) -> Response {
    let components = state.component_readiness();
    let all_ready = state.ready.load(Ordering::Acquire) && components.values().all(|ok| *ok);
    let (status_code, label) = if all_ready {
        (StatusCode::OK, "ready")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not_ready")
    };
    let payload = ReadyResponse {
        status: label,
        service: DAEMON_NAME,
        version: state.version,
        timestamp_unix: state.now_unix(),
        components,
    };
    no_store_response(status_code, Json(payload))
}

/// Preserves the anti-CDN-poisoning invariant: missing `/web/assets/*` never falls back to HTML.
#[cfg(not(feature = "web-ui"))]
async fn missing_web_asset() -> Response {
    no_store_response(StatusCode::NOT_FOUND, "not found")
}

fn no_store_response(status: StatusCode, body: impl IntoResponse) -> Response {
    let mut response = (status, body).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use aster_forge_metrics::MetricsProvider;
    use aster_forge_utils::time::SystemClock;
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use solen_core::ports::ReadinessProbe;
    use tower::ServiceExt;

    use super::{ControlPlaneState, ReadinessState, build_router};

    struct ToggleProbe {
        name: &'static str,
        flag: AtomicBool,
    }

    impl ReadinessProbe for ToggleProbe {
        fn component_name(&self) -> &'static str {
            self.name
        }

        fn is_ready(&self) -> bool {
            self.flag.load(Ordering::Acquire)
        }
    }

    async fn get_uri(router: &axum::Router, uri: &str) -> axum::response::Response {
        router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("router response")
    }

    #[tokio::test]
    async fn reverse_ws_shutdown_waits_for_last_upgrade_lease() {
        let state = ControlPlaneState::new("test", Arc::new(SystemClock));
        let first = state.sessions.subscribe();
        let last = state.sessions.subscribe();
        let drain = state.drain_reverse_ws();
        tokio::pin!(drain);
        assert!(futures_util::poll!(&mut drain).is_pending());
        assert!(state.shutdown_token.is_cancelled());
        drop(first);
        assert!(futures_util::poll!(&mut drain).is_pending());
        drop(last);
        drain.await;
    }

    #[tokio::test]
    async fn healthz_readyz_probes_metrics_and_missing_assets_obey_contracts() {
        let db_probe = Arc::new(ToggleProbe {
            name: "storage",
            flag: AtomicBool::new(true),
        });
        let provider_probe = Arc::new(ToggleProbe {
            name: "providers",
            flag: AtomicBool::new(true),
        });
        let state = ControlPlaneState::with_probes(
            "0.1.0-alpha.1",
            Arc::new(SystemClock),
            vec![
                Arc::clone(&db_probe) as Arc<dyn ReadinessProbe>,
                Arc::clone(&provider_probe) as Arc<dyn ReadinessProbe>,
            ],
        );
        let metrics = MetricsProvider::builder()
            .with_prometheus()
            .expect("prometheus builder")
            .build()
            .expect("metrics provider");
        let router = build_router(state.clone(), metrics.clone());

        let health_res = get_uri(&router, "/healthz").await;
        assert_eq!(health_res.status(), StatusCode::OK);
        assert_eq!(
            health_res
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );

        let ready_ok = get_uri(&router, "/readyz").await;
        assert_eq!(ready_ok.status(), StatusCode::OK);
        let ready_bytes = axum::body::to_bytes(ready_ok.into_body(), 4096)
            .await
            .expect("readyz body");
        let parsed: serde_json::Value = serde_json::from_slice(&ready_bytes).expect("readyz json");
        assert_eq!(
            parsed.pointer("/components/storage"),
            Some(&serde_json::json!(true))
        );
        assert_eq!(
            parsed.pointer("/components/providers"),
            Some(&serde_json::json!(true))
        );

        // Flipping a single subsystem probe unhealthy must drive /readyz to 503.
        provider_probe.flag.store(false, Ordering::Release);
        assert_eq!(
            get_uri(&router, "/readyz").await.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        provider_probe.flag.store(true, Ordering::Release);

        state.mark_ready(ReadinessState::NotReady);
        assert_eq!(
            get_uri(&router, "/readyz").await.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        let missing_asset = get_uri(&router, "/web/assets/nonexistent.js").await;
        assert_eq!(missing_asset.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            missing_asset
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );

        assert_eq!(get_uri(&router, "/metrics").await.status(), StatusCode::OK);

        metrics
            .shutdown(std::time::Duration::from_secs(1))
            .await
            .expect("metrics shutdown");
    }

    struct MockReverseWs {
        expected_token: String,
        received: std::sync::Mutex<Vec<String>>,
        sender: std::sync::Mutex<Option<Arc<dyn solen_core::ports::WsFrameSender>>>,
        disconnected: AtomicBool,
    }

    impl solen_core::ports::ReverseWsIngressPort for MockReverseWs {
        fn channel_kind(&self) -> solen_core::channel::ChannelKind {
            solen_core::channel::ChannelKind::QqPrivate
        }
        fn mount_path(&self) -> &'static str {
            "/channels/onebot/ws"
        }
        fn max_frame_bytes(&self) -> usize {
            65_536
        }
        fn authorize<'a>(
            &'a self,
            authorization_header: Option<&'a str>,
            query_access_token: Option<&'a str>,
        ) -> solen_core::ports::BoxFuture<
            'a,
            Result<solen_core::ports::WsAuthDecision, solen_core::error::SolenError>,
        > {
            let ok_bearer = authorization_header
                .and_then(|h| h.strip_prefix("Bearer "))
                .is_some_and(|t| t == self.expected_token);
            let ok_query = query_access_token.is_some_and(|t| t == self.expected_token);
            Box::pin(async move {
                Ok(if ok_bearer || ok_query {
                    solen_core::ports::WsAuthDecision::Authorized
                } else {
                    solen_core::ports::WsAuthDecision::Unauthorized
                })
            })
        }
        fn on_connected(&self, sender: Arc<dyn solen_core::ports::WsFrameSender>) -> u64 {
            *self.sender.lock().expect("lock") = Some(sender);
            1
        }
        fn on_text_frame(
            &self,
            _connection_id: u64,
            payload: String,
        ) -> solen_core::ports::BoxFuture<'_, Result<(), solen_core::error::SolenError>> {
            self.received.lock().expect("lock").push(payload.clone());
            if let Some(tx) = self.sender.lock().expect("lock").as_ref() {
                drop(tx.send_text(format!("ack:{payload}")));
            }
            Box::pin(async { Ok(()) })
        }
        fn on_disconnected(&self, _connection_id: u64) {
            self.disconnected.store(true, Ordering::Release);
        }
    }

    #[tokio::test]
    async fn reverse_ws_enforces_401_without_valid_token_and_exchanges_frames_when_authorized() {
        use futures_util::{SinkExt as _, StreamExt as _};
        use solen_core::ports::ReverseWsIngressPort;
        use tokio::net::TcpListener;
        use tokio_tungstenite::tungstenite::Message as ClientWsMsg;
        use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
        use tokio_util::sync::CancellationToken;

        let mock_ws = Arc::new(MockReverseWs {
            expected_token: "rev-secret-10001".to_owned(),
            received: std::sync::Mutex::new(Vec::new()),
            sender: std::sync::Mutex::new(None),
            disconnected: AtomicBool::new(false),
        });
        let shutdown = CancellationToken::new();
        let state = ControlPlaneState::new("0.1.0-alpha.1", Arc::new(SystemClock))
            .with_reverse_ws(Arc::clone(&mock_ws) as Arc<dyn ReverseWsIngressPort>)
            .with_shutdown_token(shutdown.clone());
        let metrics = MetricsProvider::builder()
            .with_prometheus()
            .expect("prometheus")
            .build()
            .expect("metrics");
        let router = build_router(state, metrics.clone());

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            drop(axum::serve(listener, router).await);
        });

        let missing_err =
            tokio_tungstenite::connect_async(format!("ws://{addr}/channels/onebot/ws"))
                .await
                .expect_err("missing token must fail handshake");
        assert!(format!("{missing_err}").contains("401"));

        let wrong_err = tokio_tungstenite::connect_async(format!(
            "ws://{addr}/channels/onebot/ws?access_token=wrong"
        ))
        .await
        .expect_err("wrong token must fail handshake");
        assert!(format!("{wrong_err}").contains("401"));

        let mut req = format!("ws://{addr}/channels/onebot/ws")
            .into_client_request()
            .expect("ws req");
        req.headers_mut().insert(
            header::AUTHORIZATION,
            "Bearer rev-secret-10001".parse().expect("header"),
        );
        let (mut client_ws, _resp) = tokio_tungstenite::connect_async(req)
            .await
            .expect("authorized ws connect");
        client_ws
            .send(ClientWsMsg::Text("ping-json".into()))
            .await
            .expect("send text");
        let reply = client_ws
            .next()
            .await
            .expect("reply frame")
            .expect("ok frame");
        assert_eq!(reply, ClientWsMsg::Text("ack:ping-json".into()));
        assert_eq!(
            *mock_ws.received.lock().expect("lock"),
            vec!["ping-json".to_owned()]
        );

        shutdown.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while !mock_ws.disconnected.load(Ordering::Acquire) {
                tokio::time::sleep(std::time::Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("disconnect callback runs on shutdown");
        assert!(mock_ws.disconnected.load(Ordering::Acquire));

        server.abort();
        metrics
            .shutdown(std::time::Duration::from_secs(1))
            .await
            .expect("metrics shutdown");
    }
}

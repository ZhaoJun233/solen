//! Layer 2 headless HTTP control plane built on Axum 0.8 and `aster_forge_observability`.
//!
//! Provides `/healthz`, `/readyz`, `/metrics`, and the Fail-Closed `/web/assets/*` 404
//! `Cache-Control: no-store` anti-CDN-poisoning guardrail. Per RFC 0002, Solen is permanently
//! headless (zero frontend code) and exposes a concise `/api/v1/*` admin surface in Phase 4.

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

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use aster_forge_metrics::MetricsProvider;
use aster_forge_utils::time::TimeSource;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use serde::Serialize;
use solen_core::DAEMON_NAME;
use tower_http::compression::CompressionLayer;

/// Shared state injected into the Axum control-plane router.
#[derive(Clone)]
pub struct ControlPlaneState {
    version: &'static str,
    time_source: Arc<dyn TimeSource>,
    ready: Arc<AtomicBool>,
}

impl ControlPlaneState {
    /// Creates a new [`ControlPlaneState`] with an explicit [`TimeSource`].
    #[must_use]
    pub fn new(version: &'static str, time_source: Arc<dyn TimeSource>) -> Self {
        Self {
            version,
            time_source,
            ready: Arc::new(AtomicBool::new(true)),
        }
    }

    /// Updates readiness reported by `/readyz`.
    pub fn mark_ready(&self, status: ReadinessState) {
        let value = match status {
            ReadinessState::Ready => true,
            ReadinessState::NotReady => false,
        };
        self.ready.store(value, Ordering::Release);
    }

    /// Returns whether the service currently reports ready.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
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

/// Builds the Axum control-plane router with observability endpoints and strict cache headers.
pub fn build_router(state: ControlPlaneState, metrics: MetricsProvider) -> Router {
    let metrics_router =
        aster_forge_observability::axum::prometheus_router("/metrics").layer(Extension(metrics));

    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/web/assets/{*path}", get(missing_web_asset))
        .with_state(state)
        .merge(metrics_router)
        .layer(CompressionLayer::new())
}

async fn healthz(State(state): State<ControlPlaneState>) -> Response {
    let payload = HealthResponse {
        status: "ok",
        service: DAEMON_NAME,
        version: state.version,
        timestamp_unix: state.time_source.now().timestamp(),
    };
    no_store_response(StatusCode::OK, Json(payload))
}

async fn readyz(State(state): State<ControlPlaneState>) -> Response {
    let (status_code, label) = if state.is_ready() {
        (StatusCode::OK, "ready")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not_ready")
    };
    let payload = HealthResponse {
        status: label,
        service: DAEMON_NAME,
        version: state.version,
        timestamp_unix: state.time_source.now().timestamp(),
    };
    no_store_response(status_code, Json(payload))
}

/// Preserves the anti-CDN-poisoning invariant: missing `/web/assets/*` never falls back to HTML.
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
    use super::{ControlPlaneState, ReadinessState, build_router};
    use aster_forge_metrics::MetricsProvider;
    use aster_forge_utils::time::SystemClock;
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use std::sync::Arc;
    use tower::ServiceExt;

    #[tokio::test]
    async fn healthz_readyz_metrics_and_missing_assets_obey_contracts() {
        let state = ControlPlaneState::new("0.1.0-alpha.1", Arc::new(SystemClock));
        let metrics = MetricsProvider::builder()
            .with_prometheus()
            .expect("prometheus builder")
            .build()
            .expect("metrics provider");
        let router = build_router(state.clone(), metrics.clone());

        let health_res = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("healthz response");
        assert_eq!(health_res.status(), StatusCode::OK);
        assert_eq!(
            health_res
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let health_bytes = axum::body::to_bytes(health_res.into_body(), 4096)
            .await
            .expect("healthz body");
        let parsed: serde_json::Value =
            serde_json::from_slice(&health_bytes).expect("healthz json");
        assert_eq!(
            parsed.get("status").and_then(serde_json::Value::as_str),
            Some("ok")
        );
        assert_eq!(
            parsed.get("service").and_then(serde_json::Value::as_str),
            Some("solend")
        );

        state.mark_ready(ReadinessState::NotReady);
        let not_ready_res = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("readyz response");
        assert_eq!(not_ready_res.status(), StatusCode::SERVICE_UNAVAILABLE);

        let missing_asset = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/web/assets/nonexistent.js")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("asset response");
        assert_eq!(missing_asset.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            missing_asset
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );

        let metrics_res = router
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("metrics response");
        assert_eq!(metrics_res.status(), StatusCode::OK);

        metrics
            .shutdown(std::time::Duration::from_secs(1))
            .await
            .expect("metrics shutdown");
    }
}

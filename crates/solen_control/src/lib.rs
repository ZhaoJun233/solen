//! Layer 2 headless HTTP control plane built on Axum 0.8 and `aster_forge_observability`.
//!
//! Provides `/healthz`, `/readyz` (aggregating live subsystem [`ReadinessProbe`]s), `/metrics`,
//! and the Fail-Closed `/web/assets/*` 404 `Cache-Control: no-store` anti-CDN-poisoning guardrail.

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

use std::collections::BTreeMap;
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
use solen_core::ports::ReadinessProbe;
use tower_http::compression::CompressionLayer;

/// Shared state injected into the Axum control-plane router.
#[derive(Clone)]
pub struct ControlPlaneState {
    version: &'static str,
    time_source: Arc<dyn TimeSource>,
    ready: Arc<AtomicBool>,
    probes: Arc<Vec<Arc<dyn ReadinessProbe>>>,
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
        }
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
}

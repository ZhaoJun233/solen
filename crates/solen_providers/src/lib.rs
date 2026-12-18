//! Layer 1 multi-provider LLM HTTP/SSE streaming clients, logical model routing, and three-state
//! circuit breakers.
//!
//! Isolated from `solen_engine` (Layer 2) so core Bot orchestration remains 100% network-free
//! and deterministic under unit tests.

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

pub mod sse;
pub mod wire;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aster_forge_http::{HttpClient, HttpClientBuildError};
use aster_forge_utils::time::{SystemClock, TimeSource};
use serde::{Deserialize, Serialize};
use solen_core::config::{ModelRouteCandidate, ProviderEndpointConfig, ProviderProtocol};
use solen_core::content::ContentBlock;
use solen_core::error::{ErrorKind, SolenError};
use solen_core::ports::{
    BoxFuture, CancelTokenPort, LlmProviderPort, LlmRequest, LlmResponse, LlmStreamSink,
    ReadinessProbe, SecretStore,
};
use thiserror::Error;
use tokio_util::sync::CancellationToken;

use crate::sse::SseParser;
use crate::wire::{StreamAccumulator, classify_http_status, encode_request};

/// Alias preserving Phase 0.5 naming (`ProviderKind` == Layer 0 `ProviderProtocol`).
pub type ProviderKind = ProviderProtocol;

/// Errors raised while constructing [`ProviderRouter`].
#[derive(Debug, Error)]
pub enum ProviderBuildError {
    /// Failed to build the shared `aster_forge_http::HttpClient` pool.
    #[error("failed to build provider HTTP client: {0}")]
    HttpClient(#[from] HttpClientBuildError),
}

/// Bridges `tokio_util::sync::CancellationToken` to the runtime-agnostic Layer 0 [`CancelTokenPort`].
#[derive(Debug, Clone)]
pub struct TokioCancelAdapter {
    token: CancellationToken,
}

impl TokioCancelAdapter {
    /// Wraps a [`CancellationToken`] for passing into [`LlmProviderPort::complete_stream`].
    #[must_use]
    pub const fn new(token: CancellationToken) -> Self {
        Self { token }
    }
}

impl CancelTokenPort for TokioCancelAdapter {
    fn is_cancelled(&self) -> bool {
        self.token.is_cancelled()
    }

    fn cancelled(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.token.cancelled().await;
        })
    }

    fn cancel_probe(&self) -> Arc<dyn Fn() -> bool + Send + Sync> {
        let token = self.token.clone();
        Arc::new(move || token.is_cancelled())
    }
}

/// Three-state circuit breaker status for a single upstream provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    /// Requests flow normally.
    Closed,
    /// Upstream tripped after consecutive transient failures; fast-fail until cooldown expires.
    Open {
        /// Unix timestamp (seconds) after which a half-open probe is permitted.
        retry_after_unix: i64,
    },
    /// Allowing a single probe request to check upstream recovery.
    HalfOpen,
}

/// Deterministic per-provider circuit breaker driven by caller-supplied timestamps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CircuitBreaker {
    failure_threshold: u32,
    cooldown_secs: i64,
    consecutive_failures: u32,
    state: CircuitState,
    half_open_probe_in_flight: bool,
}

impl CircuitBreaker {
    /// Constructs a new circuit breaker with a minimum threshold of 1 failure and 1s cooldown.
    #[must_use]
    pub const fn new(failure_threshold: u32, cooldown_secs: i64) -> Self {
        let clamped_threshold = if failure_threshold == 0 {
            1
        } else {
            failure_threshold
        };
        let clamped_cooldown = if cooldown_secs < 1 { 1 } else { cooldown_secs };
        Self {
            failure_threshold: clamped_threshold,
            cooldown_secs: clamped_cooldown,
            consecutive_failures: 0,
            state: CircuitState::Closed,
            half_open_probe_in_flight: false,
        }
    }

    /// Returns the current circuit state evaluated at `now_unix` (transitions `Open` -> `HalfOpen`).
    pub fn evaluate(&mut self, now_unix: i64) -> CircuitState {
        if let CircuitState::Open { retry_after_unix } = self.state
            && now_unix >= retry_after_unix
        {
            self.state = CircuitState::HalfOpen;
            self.half_open_probe_in_flight = false;
        }
        self.state
    }

    /// Returns `true` when the provider is allowed to accept a request at `now_unix`.
    pub fn allows_request(&mut self, now_unix: i64) -> bool {
        match self.evaluate(now_unix) {
            CircuitState::Closed => true,
            CircuitState::HalfOpen => !self.half_open_probe_in_flight,
            CircuitState::Open { .. } => false,
        }
    }

    /// Attempts to claim a permit for a request at `now_unix` (allows only one in-flight probe in `HalfOpen`).
    pub fn try_acquire(&mut self, now_unix: i64) -> bool {
        match self.evaluate(now_unix) {
            CircuitState::Closed => true,
            CircuitState::HalfOpen => {
                if self.half_open_probe_in_flight {
                    false
                } else {
                    self.half_open_probe_in_flight = true;
                    true
                }
            }
            CircuitState::Open { .. } => false,
        }
    }

    /// Releases a `HalfOpen` probe slot without counting a failure (for example on cancellation).
    pub const fn release_probe(&mut self) {
        self.half_open_probe_in_flight = false;
    }

    /// Records a successful upstream response, resetting the breaker to [`CircuitState::Closed`].
    pub const fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.state = CircuitState::Closed;
        self.half_open_probe_in_flight = false;
    }

    /// Records an error outcome; only [`ErrorKind::Transient`] increments the circuit trip counter.
    pub const fn record_error(&mut self, kind: ErrorKind, now_unix: i64) {
        self.half_open_probe_in_flight = false;
        if !kind.is_retryable() {
            return;
        }
        if matches!(self.state, CircuitState::HalfOpen) {
            self.state = CircuitState::Open {
                retry_after_unix: now_unix.saturating_add(self.cooldown_secs),
            };
            return;
        }
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures >= self.failure_threshold {
            self.state = CircuitState::Open {
                retry_after_unix: now_unix.saturating_add(self.cooldown_secs),
            };
        }
    }
}

/// Static descriptor for a configured LLM provider route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderDescriptor {
    /// Stable provider identifier (for example `openai-primary`).
    pub id: String,
    /// Upstream protocol family.
    pub kind: ProviderKind,
    /// Default model identifier served by this provider.
    pub default_model: String,
    /// Lower priority value is tried first during failover.
    pub priority: u16,
    /// Whether this provider supports bounded multimodal image inputs.
    pub supports_vision: bool,
}

/// Multi-provider LLM router implementing [`LlmProviderPort`] with HTTP/SSE streaming,
/// alias-based failover chains, per-provider circuit breakers, and cancellation propagation.
#[derive(Clone)]
pub struct ProviderRouter {
    descriptors: Vec<ProviderDescriptor>,
    endpoints: BTreeMap<String, ProviderEndpointConfig>,
    routes: BTreeMap<String, Vec<ModelRouteCandidate>>,
    breakers: Arc<Mutex<BTreeMap<String, CircuitBreaker>>>,
    http: Option<HttpClient>,
    secrets: Option<Arc<dyn SecretStore>>,
    time_source: Arc<dyn TimeSource>,
    base_backoff_ms: u64,
}

impl std::fmt::Debug for ProviderRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderRouter")
            .field("provider_count", &self.descriptors.len())
            .field("endpoint_count", &self.endpoints.len())
            .field("route_count", &self.routes.len())
            .finish_non_exhaustive()
    }
}

impl Default for ProviderRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl ProviderRouter {
    /// Creates an empty provider router (Fail-Closed on completion until endpoints are configured).
    #[must_use]
    pub fn new() -> Self {
        Self {
            descriptors: Vec::new(),
            endpoints: BTreeMap::new(),
            routes: BTreeMap::new(),
            breakers: Arc::new(Mutex::new(BTreeMap::new())),
            http: None,
            secrets: None,
            time_source: Arc::new(SystemClock),
            base_backoff_ms: 50,
        }
    }

    /// Constructs a live HTTP/SSE [`ProviderRouter`] from validated configuration, optional
    /// [`SecretStore`], and injected [`TimeSource`].
    ///
    /// # Errors
    /// Returns [`ProviderBuildError`] if the underlying `aster_forge_http::HttpClient` cannot be built.
    pub fn from_config(
        providers: &[ProviderEndpointConfig],
        models: &BTreeMap<String, Vec<ModelRouteCandidate>>,
        secrets: Option<Arc<dyn SecretStore>>,
        time_source: Arc<dyn TimeSource>,
    ) -> Result<Self, ProviderBuildError> {
        let http = HttpClient::builder()
            .user_agent(concat!("solen/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_mins(1))
            .without_total_timeout()
            .build()?;
        let mut router = Self {
            descriptors: Vec::new(),
            endpoints: BTreeMap::new(),
            routes: models.clone(),
            breakers: Arc::new(Mutex::new(BTreeMap::new())),
            http: Some(http),
            secrets,
            time_source,
            base_backoff_ms: 50,
        };
        for endpoint in providers {
            router.register_endpoint(endpoint.clone());
        }
        Ok(router)
    }

    /// Overrides the base retry backoff duration (useful for deterministic fast unit tests).
    #[must_use]
    pub const fn with_base_backoff_ms(mut self, base_backoff_ms: u64) -> Self {
        self.base_backoff_ms = base_backoff_ms;
        self
    }

    /// Registers a static provider descriptor (preserving Phase 0.5 API).
    pub fn register(&mut self, descriptor: ProviderDescriptor) {
        self.descriptors.push(descriptor);
        self.descriptors.sort_by_key(|item| item.priority);
    }

    /// Registers a live HTTP/SSE provider endpoint together with its independent circuit breaker.
    pub fn register_endpoint(&mut self, endpoint: ProviderEndpointConfig) {
        let descriptor = ProviderDescriptor {
            id: endpoint.id.clone(),
            kind: endpoint.kind,
            default_model: endpoint.default_model.clone(),
            priority: endpoint.priority,
            supports_vision: endpoint.supports_vision,
        };
        self.descriptors.retain(|item| item.id != descriptor.id);
        self.descriptors.push(descriptor);
        self.descriptors.sort_by_key(|item| item.priority);

        let breaker = CircuitBreaker::new(
            endpoint.breaker_failure_threshold,
            endpoint.breaker_cooldown_secs,
        );
        if let Ok(mut guard) = self.breakers.lock() {
            guard.insert(endpoint.id.clone(), breaker);
        }
        self.endpoints.insert(endpoint.id.clone(), endpoint);
    }

    /// Configures an ordered candidate chain for a logical model alias (for example `default`, `fast`, `vision`).
    pub fn set_model_route(
        &mut self,
        alias: impl Into<String>,
        candidates: Vec<ModelRouteCandidate>,
    ) {
        self.routes.insert(alias.into(), candidates);
    }

    /// Returns configured provider descriptors ordered by ascending priority.
    #[must_use]
    pub fn providers(&self) -> &[ProviderDescriptor] {
        &self.descriptors
    }

    /// Inspects the evaluated [`CircuitState`] of a named provider at the current injected clock time.
    #[must_use]
    pub fn circuit_state(&self, provider_id: &str) -> Option<CircuitState> {
        let now_unix = self.now_unix();
        let mut guard = self.breakers.lock().ok()?;
        guard
            .get_mut(provider_id)
            .map(|breaker| breaker.evaluate(now_unix))
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "solen_providers has no aster_forge_db dependency; reads injected TimeSource directly"
    )]
    fn now_unix(&self) -> i64 {
        self.time_source.now().timestamp()
    }

    fn resolve_candidates(&self, request: &LlmRequest) -> Vec<(ProviderEndpointConfig, String)> {
        let mut candidates = self.route_candidates(&request.model_alias);
        if request_contains_images(request) {
            candidates.retain(|(ep, _)| ep.supports_vision);
        }
        candidates
    }
    fn route_candidates(&self, alias: &str) -> Vec<(ProviderEndpointConfig, String)> {
        if let Some(entries) = self
            .routes
            .get(alias)
            .or_else(|| self.routes.get("default"))
        {
            return entries
                .iter()
                .filter_map(|candidate| {
                    let ep = self.endpoints.get(&candidate.provider_id)?;
                    Some((
                        ep.clone(),
                        candidate
                            .model
                            .clone()
                            .unwrap_or_else(|| ep.default_model.clone()),
                    ))
                })
                .collect();
        }
        let mut sorted: Vec<_> = self.endpoints.values().collect();
        sorted.sort_by_key(|ep| (ep.priority, ep.id.as_str()));
        sorted
            .into_iter()
            .map(|ep| (ep.clone(), ep.default_model.clone()))
            .collect()
    }

    async fn execute_single_candidate(
        &self,
        client: &HttpClient,
        endpoint: &ProviderEndpointConfig,
        model: &str,
        request: &LlmRequest,
        sink: Option<&dyn LlmStreamSink>,
        cancel: Option<&dyn CancelTokenPort>,
    ) -> Result<LlmResponse, SolenError> {
        if cancel.is_some_and(CancelTokenPort::is_cancelled) {
            return Err(SolenError::Cancelled {
                component: "providers",
            });
        }

        let encoded = encode_request(endpoint.kind, &endpoint.base_url, model, request)?;
        let api_key = self.resolve_api_key(endpoint).await?;

        let mut req_builder = client
            .post(&encoded.url)
            .header("accept", "text/event-stream")
            .json(&encoded.body);
        if endpoint.timeout_ms > 0 {
            req_builder = req_builder.timeout(Duration::from_millis(endpoint.timeout_ms));
        }

        if let Some(secret) = api_key {
            match endpoint.kind {
                ProviderProtocol::OpenAiCompatible => {
                    req_builder = req_builder.bearer_auth(secret.expose());
                }
                ProviderProtocol::Anthropic => {
                    req_builder = req_builder
                        .header("x-api-key", secret.expose())
                        .header("anthropic-version", "2023-06-01");
                }
                ProviderProtocol::Gemini => {
                    // Send Gemini key via header rather than URL query string to prevent URL leakage.
                    req_builder = req_builder.header("x-goog-api-key", secret.expose());
                }
            }
        } else if endpoint.kind == ProviderProtocol::Anthropic {
            req_builder = req_builder.header("anthropic-version", "2023-06-01");
        }

        let built_req = req_builder.build().map_err(|_err| SolenError::Permanent {
            component: "providers",
            detail: format!(
                "failed to construct HTTP request for provider '{}'",
                endpoint.id
            ),
        })?;

        let response = await_cancellable(client.execute(built_req), cancel)
            .await?
            .map_err(|err| classify_transport_error(&endpoint.id, &err))?;

        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(classify_http_status(&endpoint.id, status));
        }

        read_sse_stream(
            response,
            endpoint.kind,
            endpoint.id.clone(),
            model.to_owned(),
            sink,
            cancel,
        )
        .await
    }

    async fn resolve_api_key(
        &self,
        endpoint: &ProviderEndpointConfig,
    ) -> Result<Option<solen_core::ports::SecretValue>, SolenError> {
        let Some(key_ref) = endpoint.api_key_ref.as_deref() else {
            return Ok(None);
        };
        if let Some(store) = &self.secrets {
            let resolved = store.resolve(key_ref).await?;
            if resolved.is_none() {
                return Err(SolenError::Permanent {
                    component: "providers",
                    detail: format!("missing configured secret for provider '{}'", endpoint.id),
                });
            }
            return Ok(resolved);
        }
        if let Some(env_var) = key_ref
            .trim()
            .strip_prefix("${")
            .and_then(|rest| rest.strip_suffix('}'))
        {
            if let Ok(val) = std::env::var(env_var)
                && !val.is_empty()
            {
                return Ok(Some(solen_core::ports::SecretValue::new(val)));
            }
            return Err(SolenError::Permanent {
                component: "providers",
                detail: format!("missing environment secret for provider '{}'", endpoint.id),
            });
        }
        Err(SolenError::Permanent {
            component: "providers",
            detail: format!(
                "secret store not wired to resolve credentials for provider '{}'",
                endpoint.id
            ),
        })
    }

    fn try_acquire_breaker(&self, provider_id: &str) -> bool {
        let now_unix = self.now_unix();
        match self.breakers.lock() {
            Ok(mut guard) => guard
                .get_mut(provider_id)
                .is_none_or(|breaker| breaker.try_acquire(now_unix)),
            Err(_) => false,
        }
    }

    fn record_breaker_success(&self, provider_id: &str) {
        if let Ok(mut guard) = self.breakers.lock()
            && let Some(breaker) = guard.get_mut(provider_id)
        {
            breaker.record_success();
        }
    }

    fn record_breaker_error(&self, provider_id: &str, kind: ErrorKind) {
        let now_unix = self.now_unix();
        if let Ok(mut guard) = self.breakers.lock()
            && let Some(breaker) = guard.get_mut(provider_id)
        {
            breaker.record_error(kind, now_unix);
        }
    }

    fn release_breaker_probe(&self, provider_id: &str) {
        if let Ok(mut guard) = self.breakers.lock()
            && let Some(breaker) = guard.get_mut(provider_id)
        {
            breaker.release_probe();
        }
    }
}

impl LlmProviderPort for ProviderRouter {
    fn supports_vision_for_alias(&self, alias: &str) -> solen_core::ports::VisionCapability {
        use solen_core::ports::VisionCapability;
        if self
            .route_candidates(alias)
            .iter()
            .any(|(ep, _)| ep.supports_vision)
        {
            VisionCapability::Supported
        } else {
            VisionCapability::Unsupported
        }
    }

    fn provider_id(&self) -> &'static str {
        "provider_router"
    }

    fn complete<'a>(
        &'a self,
        request: &'a LlmRequest,
    ) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
        self.complete_stream(request, None, None)
    }

    fn complete_stream<'a>(
        &'a self,
        request: &'a LlmRequest,
        sink: Option<&'a dyn LlmStreamSink>,
        cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
        Box::pin(async move {
            let candidates = self.resolve_candidates(request);
            if candidates.is_empty() && request_contains_images(request) {
                return Err(SolenError::PolicyDenied {
                    component: "providers",
                    reason: "vision_provider_unavailable",
                });
            }
            if candidates.is_empty() {
                return Err(SolenError::Permanent {
                    component: "providers",
                    detail: format!(
                        "no LLM provider configured for model alias '{}'",
                        request.model_alias
                    ),
                });
            }
            let Some(client) = self.http.clone() else {
                return Err(SolenError::Internal {
                    component: "providers",
                    detail: "provider router has no initialized HTTP client".to_owned(),
                });
            };

            let mut last_transient: Option<SolenError> = None;
            let mut skipped_open_count: usize = 0;

            for (attempt_idx, (endpoint, model)) in candidates.iter().enumerate() {
                if cancel.is_some_and(CancelTokenPort::is_cancelled) {
                    return Err(SolenError::Cancelled {
                        component: "providers",
                    });
                }
                if !self.try_acquire_breaker(&endpoint.id) {
                    skipped_open_count = skipped_open_count.saturating_add(1);
                    aster_forge_logging::debug!(
                        provider = %endpoint.id,
                        "skipping provider with open circuit breaker"
                    );
                    continue;
                }

                match self
                    .execute_single_candidate(&client, endpoint, model, request, sink, cancel)
                    .await
                {
                    Ok(response) => {
                        self.record_breaker_success(&endpoint.id);
                        return Ok(response);
                    }
                    Err(err) => {
                        let kind = err.kind();
                        if kind == ErrorKind::Cancelled {
                            self.release_breaker_probe(&endpoint.id);
                            return Err(err);
                        }
                        self.record_breaker_error(&endpoint.id, kind);
                        if !kind.is_retryable() {
                            // Permanent / PolicyDenied errors fail fast without touching fallbacks.
                            aster_forge_logging::warn!(
                                provider = %endpoint.id,
                                error_kind = kind.as_str(),
                                "provider failed permanently; fail-fast without fallback"
                            );
                            return Err(err);
                        }
                        aster_forge_logging::warn!(
                            provider = %endpoint.id,
                            attempt = attempt_idx,
                            "provider transient failure; failing over to next candidate"
                        );
                        last_transient = Some(err);
                        if attempt_idx.saturating_add(1) < candidates.len()
                            && self.base_backoff_ms > 0
                        {
                            let jitter_ms =
                                deterministic_jitter_ms(self.base_backoff_ms, attempt_idx);
                            sleep_cancellable(Duration::from_millis(jitter_ms), cancel).await?;
                        }
                    }
                }
            }

            if let Some(err) = last_transient {
                return Err(err);
            }
            if skipped_open_count > 0 {
                return Err(SolenError::Transient {
                    component: "providers",
                    detail: "all candidate provider circuit breakers are open".to_owned(),
                });
            }
            Err(SolenError::Transient {
                component: "providers",
                detail: "no candidate provider completed the request".to_owned(),
            })
        })
    }
}

impl ReadinessProbe for ProviderRouter {
    fn component_name(&self) -> &'static str {
        "providers"
    }

    fn is_ready(&self) -> bool {
        if self.endpoints.is_empty() {
            return true;
        }
        let now_unix = self.now_unix();
        match self.breakers.lock() {
            Ok(mut guard) => guard
                .values_mut()
                .any(|breaker| breaker.allows_request(now_unix)),
            Err(_) => false,
        }
    }
}

async fn read_sse_stream(
    mut response: reqwest::Response,
    kind: ProviderProtocol,
    provider_id: String,
    model: String,
    sink: Option<&dyn LlmStreamSink>,
    cancel: Option<&dyn CancelTokenPort>,
) -> Result<LlmResponse, SolenError> {
    let mut parser = SseParser::new();
    let mut acc = StreamAccumulator::new(kind, provider_id.clone(), model);

    while let Some(chunk) = await_cancellable(response.chunk(), cancel)
        .await?
        .map_err(|err| classify_transport_error(&provider_id, &err))?
    {
        let frames = parser
            .push_bytes(&chunk)
            .map_err(|err| SolenError::Transient {
                component: "providers",
                detail: format!("provider '{provider_id}' SSE framing limit exceeded ({err})"),
            })?;
        for frame in frames {
            let events = acc.consume_frame(&frame)?;
            if let Some(target) = sink {
                for event in events {
                    target.on_event(event);
                }
            }
        }
    }

    let trailing_frames = parser.finish().map_err(|err| SolenError::Transient {
        component: "providers",
        detail: format!("provider '{provider_id}' SSE framing limit exceeded ({err})"),
    })?;
    for frame in trailing_frames {
        let events = acc.consume_frame(&frame)?;
        if let Some(target) = sink {
            for event in events {
                target.on_event(event);
            }
        }
    }
    let final_events = acc.finish_events();
    if let Some(target) = sink {
        for event in final_events {
            target.on_event(event);
        }
    }
    Ok(acc.into_response())
}

async fn await_cancellable<F, T>(
    future: F,
    cancel: Option<&dyn CancelTokenPort>,
) -> Result<T, SolenError>
where
    F: std::future::Future<Output = T>,
{
    let Some(token) = cancel else {
        return Ok(future.await);
    };
    if token.is_cancelled() {
        return Err(SolenError::Cancelled {
            component: "providers",
        });
    }
    tokio::select! {
        biased;
        () = token.cancelled() => Err(SolenError::Cancelled {
            component: "providers",
        }),
        output = future => Ok(output),
    }
}

async fn sleep_cancellable(
    duration: Duration,
    cancel: Option<&dyn CancelTokenPort>,
) -> Result<(), SolenError> {
    await_cancellable(tokio::time::sleep(duration), cancel).await
}

fn classify_transport_error(provider_id: &str, err: &reqwest::Error) -> SolenError {
    if err.is_timeout() {
        return SolenError::Transient {
            component: "providers",
            detail: format!("provider '{provider_id}' transport failure (timeout)"),
        };
    }
    if err.is_connect() {
        return SolenError::Transient {
            component: "providers",
            detail: format!("provider '{provider_id}' transport failure (connect_error)"),
        };
    }
    if err.is_body() {
        return SolenError::Transient {
            component: "providers",
            detail: format!("provider '{provider_id}' transport failure (stream_body_error)"),
        };
    }
    if err.is_builder() || err.is_redirect() {
        return SolenError::Permanent {
            component: "providers",
            detail: format!("provider '{provider_id}' request failure (invalid_request)"),
        };
    }
    SolenError::Transient {
        component: "providers",
        detail: format!("provider '{provider_id}' transport failure (io_error)"),
    }
}

fn request_contains_images(request: &LlmRequest) -> bool {
    request.messages.iter().any(|msg| {
        msg.blocks.iter().any(|block| {
            matches!(
                block,
                ContentBlock::Image { .. } | ContentBlock::ImageRef { .. }
            )
        })
    })
}

fn deterministic_jitter_ms(base_ms: u64, attempt_idx: usize) -> u64 {
    let shift = u32::try_from(attempt_idx.min(4)).unwrap_or(4);
    let factor = 1_u64.checked_shl(shift).unwrap_or(16);
    let jitter = u64::try_from(attempt_idx.saturating_mul(17) % 23).unwrap_or(0);
    base_ms.saturating_mul(factor).saturating_add(jitter)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use aster_forge_utils::time::TimeSource;
    use axum::body::Body;
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::Response;
    use axum::routing::post;
    use axum::{Json, Router};
    use chrono::{DateTime, Utc};
    use serde_json::Value;
    use solen_core::config::{ModelRouteCandidate, ProviderEndpointConfig, ProviderProtocol};
    use solen_core::content::{BoundedImage, ContentBlock};
    use solen_core::error::ErrorKind;
    use solen_core::ports::{
        BoxFuture, LlmMessage, LlmProviderPort, LlmRequest, LlmStreamEvent, LlmStreamSink,
        ReadinessProbe, SecretStore, SecretValue,
    };
    use tokio::net::TcpListener;
    use tokio_util::sync::CancellationToken;

    use super::{
        CircuitBreaker, CircuitState, ProviderDescriptor, ProviderKind, ProviderRouter,
        TokioCancelAdapter,
    };

    #[derive(Debug)]
    struct VirtualClock {
        unix_secs: AtomicI64,
    }

    impl VirtualClock {
        fn new(unix_secs: i64) -> Self {
            Self {
                unix_secs: AtomicI64::new(unix_secs),
            }
        }

        fn advance(&self, delta_secs: i64) {
            self.unix_secs.fetch_add(delta_secs, Ordering::AcqRel);
        }
    }

    impl TimeSource for VirtualClock {
        fn now(&self) -> DateTime<Utc> {
            let secs = self.unix_secs.load(Ordering::Acquire);
            DateTime::<Utc>::from_timestamp(secs, 0).expect("valid unix timestamp")
        }
    }

    struct MapSecrets(BTreeMap<String, String>);

    impl SecretStore for MapSecrets {
        fn resolve<'a>(
            &'a self,
            secret_ref: &'a str,
        ) -> BoxFuture<'a, Result<Option<SecretValue>, solen_core::error::SolenError>> {
            Box::pin(async move { Ok(self.0.get(secret_ref).cloned().map(SecretValue::new)) })
        }

        fn put<'a>(
            &'a self,
            _name: &'a str,
            _value: &'a SecretValue,
            _updated_unix: i64,
        ) -> BoxFuture<'a, Result<(), solen_core::error::SolenError>> {
            Box::pin(async { Ok(()) })
        }

        fn delete<'a>(
            &'a self,
            _name: &'a str,
        ) -> BoxFuture<'a, Result<(), solen_core::error::SolenError>> {
            Box::pin(async { Ok(()) })
        }

        fn list_names(&self) -> BoxFuture<'_, Result<Vec<String>, solen_core::error::SolenError>> {
            Box::pin(async { Ok(self.0.keys().cloned().collect()) })
        }
    }

    #[derive(Default)]
    struct CollectingSink {
        events: Mutex<Vec<LlmStreamEvent>>,
    }

    impl LlmStreamSink for CollectingSink {
        fn on_event(&self, event: LlmStreamEvent) {
            if let Ok(mut guard) = self.events.lock() {
                guard.push(event);
            }
        }
    }

    #[derive(Default)]
    struct MockServerState {
        last_openai_body: Mutex<Option<Value>>,
        last_anthropic_body: Mutex<Option<Value>>,
        last_gemini_body: Mutex<Option<Value>>,
        last_gemini_key_header: Mutex<Option<String>>,
        primary_calls: AtomicUsize,
        fallback_calls: AtomicUsize,
    }

    async fn spawn_mock_llm_server(
        state: Arc<MockServerState>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let app = Router::new()
            .route("/openai/chat/completions", post(handle_openai))
            .route("/anthropic/v1/messages", post(handle_anthropic))
            .route(
                "/gemini/models/gemini-2.5-flash:streamGenerateContent",
                post(handle_gemini),
            )
            .route("/fail429/chat/completions", post(handle_429))
            .route("/fail401/chat/completions", post(handle_401))
            .route("/slow/chat/completions", post(handle_slow_sse))
            .route("/oversized/chat/completions", post(handle_oversized_sse))
            .with_state(state);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock llm listener");
        let addr = listener.local_addr().expect("mock addr");
        let handle = tokio::spawn(async move {
            drop(axum::serve(listener, app).await);
        });
        (format!("http://{addr}"), handle)
    }

    async fn handle_openai(
        State(state): State<Arc<MockServerState>>,
        Json(body): Json<Value>,
    ) -> Response {
        state.fallback_calls.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut guard) = state.last_openai_body.lock() {
            *guard = Some(body);
        }
        let sse = concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"Hello \"}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"Solen!\",\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"function\":{\"name\":\"websearch\",\"arguments\":\"{\\\"q\\\":\\\"rust\\\"}\"}}]},\"finish_reason\":\"stop\"}]}\n\n",
            "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":5}}\n\n",
            "data: [DONE]\n\n"
        );
        Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/event-stream")
            .body(Body::from(sse))
            .expect("openai sse response")
    }

    async fn handle_anthropic(
        State(state): State<Arc<MockServerState>>,
        Json(body): Json<Value>,
    ) -> Response {
        if let Ok(mut guard) = state.last_anthropic_body.lock() {
            *guard = Some(body);
        }
        let sse = concat!(
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":15}}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Anthropic \"}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"reply\"}}\n\n",
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":8}}\n\n",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
        );
        Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/event-stream")
            .body(Body::from(sse))
            .expect("anthropic sse response")
    }

    async fn handle_gemini(
        State(state): State<Arc<MockServerState>>,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> Response {
        if let Ok(mut guard) = state.last_gemini_body.lock() {
            *guard = Some(body);
        }
        if let Ok(mut guard) = state.last_gemini_key_header.lock() {
            *guard = headers
                .get("x-goog-api-key")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
        }
        let sse = concat!(
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Gemini \"}]}}]}\n\n",
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"stream\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":9,\"candidatesTokenCount\":4}}\n\n"
        );
        Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/event-stream")
            .body(Body::from(sse))
            .expect("gemini sse response")
    }

    async fn handle_429(State(state): State<Arc<MockServerState>>) -> Response {
        let count = state.primary_calls.fetch_add(1, Ordering::AcqRel);
        if count >= 2 {
            let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"recovered\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
            return Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/event-stream")
                .body(Body::from(sse))
                .expect("recovered response");
        }
        Response::builder()
            .status(StatusCode::TOO_MANY_REQUESTS)
            .body(Body::from("rate limit exceeded"))
            .expect("429 response")
    }

    async fn handle_401(State(state): State<Arc<MockServerState>>) -> Response {
        state.primary_calls.fetch_add(1, Ordering::AcqRel);
        Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .body(Body::from("invalid api key sk-secret-must-not-leak"))
            .expect("401 response")
    }

    async fn handle_slow_sse() -> Response {
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<String, std::io::Error>>(4);
        tokio::spawn(async move {
            drop(
                tx.send(Ok(
                    "data: {\"choices\":[{\"delta\":{\"content\":\"first \"}}]}\n\n".to_owned(),
                ))
                .await,
            );
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        let stream = tokio_stream_from_mpsc(rx);
        Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/event-stream")
            .body(Body::from_stream(stream))
            .expect("slow sse response")
    }

    async fn handle_oversized_sse() -> Response {
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<String, std::io::Error>>(4);
        tokio::spawn(async move {
            let chunk = "A".repeat(64 * 1024);
            // Stream up to 8 MiB without any '\n'; client must abort once MAX_SSE_LINE_BYTES is hit.
            for _ in 0..128 {
                if tx.send(Ok(chunk.clone())).await.is_err() {
                    break;
                }
            }
        });
        let stream = tokio_stream_from_mpsc(rx);
        Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/event-stream")
            .body(Body::from_stream(stream))
            .expect("oversized sse response")
    }

    fn tokio_stream_from_mpsc(
        mut rx: tokio::sync::mpsc::Receiver<Result<String, std::io::Error>>,
    ) -> impl futures_util::Stream<Item = Result<String, std::io::Error>> {
        futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx))
    }

    fn endpoint_cfg(
        id: &str,
        kind: ProviderProtocol,
        base_url: String,
        model: &str,
        priority: u16,
        threshold: u32,
    ) -> ProviderEndpointConfig {
        ProviderEndpointConfig {
            id: id.to_owned(),
            kind,
            base_url,
            default_model: model.to_owned(),
            api_key_ref: Some("test_key".to_owned()),
            priority,
            supports_vision: true,
            breaker_failure_threshold: threshold,
            breaker_cooldown_secs: 30,
            timeout_ms: 5_000,
        }
    }

    fn multimodal_request(alias: &str) -> LlmRequest {
        let img = BoundedImage::new("image/png", vec![137_u8, 80, 78, 71]).expect("valid png");
        LlmRequest {
            model_alias: alias.to_owned(),
            messages: vec![
                LlmMessage::new(
                    "system",
                    vec![ContentBlock::Text {
                        text: "You are Solen.".to_owned(),
                    }],
                ),
                LlmMessage::new(
                    "user",
                    vec![
                        ContentBlock::Text {
                            text: "Describe image".to_owned(),
                        },
                        ContentBlock::Image { image: img },
                    ],
                ),
            ],
            tools: Vec::new(),
            max_output_tokens: Some(128),
        }
    }

    #[test]
    fn circuit_breaker_trips_only_on_transient_errors_and_recovers_after_cooldown() {
        let mut breaker = CircuitBreaker::new(2, 30);
        assert!(breaker.allows_request(1_000));

        breaker.record_error(ErrorKind::Permanent, 1_001);
        breaker.record_error(ErrorKind::PolicyDenied, 1_002);
        assert_eq!(breaker.evaluate(1_003), CircuitState::Closed);

        breaker.record_error(ErrorKind::Transient, 1_010);
        assert_eq!(breaker.evaluate(1_010), CircuitState::Closed);

        breaker.record_error(ErrorKind::Transient, 1_011);
        assert_eq!(
            breaker.evaluate(1_020),
            CircuitState::Open {
                retry_after_unix: 1_041
            }
        );
        assert!(!breaker.allows_request(1_040));
        assert!(breaker.allows_request(1_041));
        assert_eq!(breaker.evaluate(1_041), CircuitState::HalfOpen);

        breaker.record_success();
        assert_eq!(breaker.evaluate(1_042), CircuitState::Closed);
    }

    #[test]
    fn router_orders_providers_by_priority_and_reports_readiness() {
        let mut router = ProviderRouter::new();
        assert!(router.is_ready());
        router.register(ProviderDescriptor {
            id: "fallback".to_owned(),
            kind: ProviderKind::Anthropic,
            default_model: "claude-sonnet".to_owned(),
            priority: 20,
            supports_vision: true,
        });
        router.register(ProviderDescriptor {
            id: "primary".to_owned(),
            kind: ProviderKind::OpenAiCompatible,
            default_model: "gpt-4o-mini".to_owned(),
            priority: 10,
            supports_vision: true,
        });
        assert_eq!(router.providers().len(), 2);
        assert_eq!(
            router.providers().first().map(|p| p.id.as_str()),
            Some("primary")
        );
    }

    fn make_test_router(
        providers: &[ProviderEndpointConfig],
        alias_map: &BTreeMap<String, Vec<ModelRouteCandidate>>,
        secret_value: &str,
        clock: Arc<dyn TimeSource>,
    ) -> ProviderRouter {
        let mut secret_map = BTreeMap::new();
        secret_map.insert("test_key".to_owned(), secret_value.to_owned());
        let secrets: Arc<dyn SecretStore> = Arc::new(MapSecrets(secret_map));
        ProviderRouter::from_config(providers, alias_map, Some(secrets), clock)
            .expect("build router")
            .with_base_backoff_ms(0)
    }

    fn alias_single(provider_id: &str) -> Vec<ModelRouteCandidate> {
        vec![ModelRouteCandidate {
            provider_id: provider_id.to_owned(),
            model: None,
        }]
    }

    fn alias_pair(primary: &str, fallback: &str) -> Vec<ModelRouteCandidate> {
        vec![
            ModelRouteCandidate {
                provider_id: primary.to_owned(),
                model: None,
            },
            ModelRouteCandidate {
                provider_id: fallback.to_owned(),
                model: None,
            },
        ]
    }

    fn captured_body_text(slot: &Mutex<Option<Value>>) -> String {
        slot.lock()
            .expect("lock")
            .as_ref()
            .expect("captured body")
            .to_string()
    }

    #[tokio::test]
    async fn streams_openai_anthropic_and_gemini_with_multimodal_image_passthrough() {
        let state = Arc::new(MockServerState::default());
        let (base, server) = spawn_mock_llm_server(Arc::clone(&state)).await;
        let clock: Arc<dyn TimeSource> = Arc::new(VirtualClock::new(1_700_000_000));
        let providers = vec![
            endpoint_cfg(
                "openai",
                ProviderProtocol::OpenAiCompatible,
                format!("{base}/openai"),
                "gpt-4o-mini",
                10,
                3,
            ),
            endpoint_cfg(
                "anthropic",
                ProviderProtocol::Anthropic,
                format!("{base}/anthropic"),
                "claude-sonnet",
                20,
                3,
            ),
            endpoint_cfg(
                "gemini",
                ProviderProtocol::Gemini,
                format!("{base}/gemini"),
                "gemini-2.5-flash",
                30,
                3,
            ),
        ];
        let alias_map = BTreeMap::from([
            ("openai_alias".to_owned(), alias_single("openai")),
            ("anthropic_alias".to_owned(), alias_single("anthropic")),
            ("gemini_alias".to_owned(), alias_single("gemini")),
        ]);
        let router = make_test_router(&providers, &alias_map, "sk-synthetic-10001", clock);

        let sink = CollectingSink::default();
        let openai_res = router
            .complete_stream(&multimodal_request("openai_alias"), Some(&sink), None)
            .await
            .expect("openai stream");
        assert_eq!(openai_res.text, "Hello Solen!");
        assert_eq!(openai_res.tool_calls.len(), 1);
        assert_eq!(openai_res.usage.input_tokens, 12);
        assert_eq!(openai_res.usage.output_tokens, 5);
        assert!(captured_body_text(&state.last_openai_body).contains("data:image/png;base64,"));

        let anthropic_res = router
            .complete_stream(&multimodal_request("anthropic_alias"), None, None)
            .await
            .expect("anthropic stream");
        assert_eq!(anthropic_res.text, "Anthropic reply");
        assert_eq!(anthropic_res.usage.input_tokens, 15);
        assert_eq!(anthropic_res.usage.output_tokens, 8);
        assert!(
            captured_body_text(&state.last_anthropic_body).contains("\"media_type\":\"image/png\"")
        );

        let gemini_res = router
            .complete_stream(&multimodal_request("gemini_alias"), None, None)
            .await
            .expect("gemini stream");
        assert_eq!(gemini_res.text, "Gemini stream");
        assert_eq!(gemini_res.usage.input_tokens, 9);
        assert_eq!(gemini_res.usage.output_tokens, 4);
        assert_eq!(
            state
                .last_gemini_key_header
                .lock()
                .expect("lock")
                .as_deref(),
            Some("sk-synthetic-10001")
        );
        assert!(captured_body_text(&state.last_gemini_body).contains("\"inline_data\""));
        server.abort();
    }

    #[tokio::test]
    async fn failover_on_429_fail_fast_on_401_and_circuit_breaker_recovery() {
        let state = Arc::new(MockServerState::default());
        let (base, server) = spawn_mock_llm_server(Arc::clone(&state)).await;
        let clock = Arc::new(VirtualClock::new(2_000));
        let providers = vec![
            endpoint_cfg(
                "primary_429",
                ProviderProtocol::OpenAiCompatible,
                format!("{base}/fail429"),
                "gpt-4o",
                10,
                2,
            ),
            endpoint_cfg(
                "fallback_ok",
                ProviderProtocol::OpenAiCompatible,
                format!("{base}/openai"),
                "gpt-4o-mini",
                20,
                2,
            ),
            endpoint_cfg(
                "bad_auth",
                ProviderProtocol::OpenAiCompatible,
                format!("{base}/fail401"),
                "gpt-4o",
                30,
                2,
            ),
        ];
        let alias_map = BTreeMap::from([
            (
                "default".to_owned(),
                alias_pair("primary_429", "fallback_ok"),
            ),
            (
                "auth_fail".to_owned(),
                alias_pair("bad_auth", "fallback_ok"),
            ),
        ]);
        let router = make_test_router(
            &providers,
            &alias_map,
            "sk-secret-must-not-leak",
            Arc::clone(&clock) as Arc<dyn TimeSource>,
        );

        let err_401 = router
            .complete(&multimodal_request("auth_fail"))
            .await
            .expect_err("401 must fail fast");
        assert_eq!(err_401.kind(), ErrorKind::Permanent);
        assert!(!err_401.to_string().contains("sk-secret-must-not-leak"));
        assert_eq!(state.fallback_calls.load(Ordering::Acquire), 0);
        assert_eq!(router.circuit_state("bad_auth"), Some(CircuitState::Closed));

        state.primary_calls.store(0, Ordering::Release);
        for _ in 0..2 {
            let res = router
                .complete(&multimodal_request("default"))
                .await
                .expect("failover");
            assert_eq!(res.provider_id, "fallback_ok");
        }
        assert!(matches!(
            router.circuit_state("primary_429"),
            Some(CircuitState::Open { .. })
        ));

        let _skip = router
            .complete(&multimodal_request("default"))
            .await
            .expect("skip open primary");
        assert_eq!(state.primary_calls.load(Ordering::Acquire), 2);

        clock.advance(30);
        assert_eq!(
            router.circuit_state("primary_429"),
            Some(CircuitState::HalfOpen)
        );
        let recovered = router
            .complete(&multimodal_request("default"))
            .await
            .expect("half-open probe succeeds");
        assert_eq!(recovered.provider_id, "primary_429");
        assert_eq!(recovered.text, "recovered");
        assert_eq!(
            router.circuit_state("primary_429"),
            Some(CircuitState::Closed)
        );
        server.abort();
    }

    #[tokio::test]
    async fn cancellation_token_aborts_in_flight_sse_stream_immediately() {
        let state = Arc::new(MockServerState::default());
        let (base, server) = spawn_mock_llm_server(Arc::clone(&state)).await;
        let clock = Arc::new(VirtualClock::new(3_000));

        let providers = vec![ProviderEndpointConfig {
            id: "slow".to_owned(),
            kind: ProviderProtocol::OpenAiCompatible,
            base_url: format!("{base}/slow"),
            default_model: "gpt-4o".to_owned(),
            api_key_ref: None,
            priority: 10,
            supports_vision: true,
            breaker_failure_threshold: 2,
            breaker_cooldown_secs: 30,
            timeout_ms: 15_000,
        }];
        let router =
            ProviderRouter::from_config(&providers, &BTreeMap::new(), None, clock).expect("router");

        let cancel_token = CancellationToken::new();
        let cancel_trigger = cancel_token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            cancel_trigger.cancel();
        });

        let adapter = TokioCancelAdapter::new(cancel_token);
        let res = tokio::time::timeout(
            Duration::from_secs(2),
            router.complete_stream(&multimodal_request("default"), None, Some(&adapter)),
        )
        .await
        .expect("must abort promptly on cancellation");

        let err = res.expect_err("expected cancelled error");
        assert_eq!(err.kind(), ErrorKind::Cancelled);
        assert_eq!(router.circuit_state("slow"), Some(CircuitState::Closed));

        server.abort();
    }

    #[tokio::test]
    async fn oversized_sse_stream_aborts_immediately_without_unbounded_buffering() {
        let state = Arc::new(MockServerState::default());
        let (base, server) = spawn_mock_llm_server(Arc::clone(&state)).await;
        let clock = Arc::new(VirtualClock::new(4_000));

        let providers = vec![ProviderEndpointConfig {
            id: "rogue_sse".to_owned(),
            kind: ProviderProtocol::OpenAiCompatible,
            base_url: format!("{base}/oversized"),
            default_model: "gpt-4o".to_owned(),
            api_key_ref: None,
            priority: 10,
            supports_vision: true,
            breaker_failure_threshold: 2,
            breaker_cooldown_secs: 30,
            timeout_ms: 5_000,
        }];
        let router =
            ProviderRouter::from_config(&providers, &BTreeMap::new(), None, clock).expect("router");

        let err = router
            .complete(&multimodal_request("default"))
            .await
            .expect_err("oversized SSE line must be rejected");
        assert_eq!(err.kind(), ErrorKind::Transient);
        assert!(err.to_string().contains("SSE framing limit exceeded"));

        server.abort();
    }

    #[tokio::test]
    async fn vision_routes_exclude_text_only_and_never_encode_remote_references() {
        use solen_core::ports::VisionCapability;
        let mut router = ProviderRouter::new();
        let mut ep = endpoint_cfg(
            "text",
            ProviderProtocol::Anthropic,
            "https://example.com".into(),
            "test",
            1,
            2,
        );
        ep.supports_vision = false;
        router.register_endpoint(ep);
        router.register_endpoint(endpoint_cfg(
            "vision",
            ProviderProtocol::Gemini,
            "https://example.com".into(),
            "test",
            2,
            2,
        ));
        router.set_model_route("default", alias_pair("text", "vision"));
        router.set_model_route("text", alias_single("text"));
        assert_eq!(
            router.supports_vision_for_alias("other"),
            VisionCapability::Supported
        );
        assert_eq!(
            router.supports_vision_for_alias("text"),
            VisionCapability::Unsupported
        );
        assert_eq!(
            router
                .resolve_candidates(&multimodal_request("default"))
                .len(),
            1
        );
        assert!(matches!(
            router.complete(&multimodal_request("text")).await,
            Err(solen_core::error::SolenError::PolicyDenied {
                reason: "vision_provider_unavailable",
                ..
            })
        ));
        let mut req = multimodal_request("default");
        req.messages
            .last_mut()
            .expect("user")
            .blocks
            .push(ContentBlock::ImageRef {
                url: "https://example.com/private-ref".into(),
                mime_type: None,
            });
        for kind in [
            ProviderProtocol::OpenAiCompatible,
            ProviderProtocol::Anthropic,
            ProviderProtocol::Gemini,
        ] {
            let encoded = super::wire::encode_request(kind, "https://example.com", "test", &req)
                .expect("encode");
            let body = encoded.body.to_string();
            assert!(body.contains("[image reference omitted]"));
            assert!(!body.contains("private-ref"));
        }
    }
}

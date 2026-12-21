//! Logical model alias routing, ordered failover, circuit-breaker gating, and per-attempt budget
//! admission (R-M3 / R-M4 / D2-A / M9).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aster_forge_http::HttpClient;
use aster_forge_utils::time::{SystemClock, TimeSource};
use serde::{Deserialize, Serialize};
use solen_core::config::{
    BudgetConfig, ModelRouteCandidate, ProviderEndpointConfig, ProviderProtocol,
};
use solen_core::content::ContentBlock;
use solen_core::error::{ErrorKind, SolenError};
use solen_core::ports::{BUDGET_REJECTED_CODE, TokenBudgetPort};
use solen_core::ports::{
    BoxFuture, CancelTokenPort, LlmProviderPort, LlmRequest, LlmResponse, LlmStreamSink,
    ReadinessProbe, SecretStore, StreamDeltaState,
};
use tokio_util::sync::CancellationToken;

use crate::ProviderBuildError;
use crate::breaker::{CircuitBreaker, CircuitState};
use crate::budget_guard::{
    BudgetAdmission, BudgetGuard, TurnBudgetState, budget_denied, usage_tokens,
};
use crate::stream::{self, StreamTargets};

/// Alias preserving Phase 0.5 naming (`ProviderKind` == Layer 0 `ProviderProtocol`).
pub type ProviderKind = ProviderProtocol;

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

/// Why one candidate attempt failed; budget policy rejections are isolated from provider health.
enum AttemptFailure {
    Budget(SolenError),
    Provider(SolenError),
}

/// Next router step after one candidate attempt completes.
enum AttemptAction {
    Succeeded(LlmResponse),
    Failover(SolenError),
    Stop(SolenError),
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
    budget: Option<BudgetGuard>,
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
            budget: None,
        }
    }

    /// Constructs a live HTTP/SSE [`ProviderRouter`] from validated configuration, optional
    /// [`SecretStore`], and injected [`TimeSource`].
    ///
    /// The shared pool bounds connection establishment and disables any whole-exchange deadline;
    /// first-byte and per-frame read-idle bounds are applied per attempt around each wait.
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
            budget: None,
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

    /// Attaches the token budget ledger port and admission policy for every upstream attempt.
    ///
    /// Budgeting stays disabled when `config.daily_token_budget` is `None`.
    #[must_use]
    pub fn with_budget_guard(
        mut self,
        budget_port: Arc<dyn TokenBudgetPort>,
        config: BudgetConfig,
    ) -> Self {
        self.budget = Some(BudgetGuard::new(budget_port, config));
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

    pub(crate) fn resolve_candidates(
        &self,
        request: &LlmRequest,
    ) -> Vec<(ProviderEndpointConfig, String)> {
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

    async fn run_attempt(
        &self,
        client: &HttpClient,
        endpoint: &ProviderEndpointConfig,
        model: &str,
        request: &LlmRequest,
        targets: StreamTargets<'_>,
        turn: &mut TurnBudgetState,
    ) -> Result<LlmResponse, AttemptFailure> {
        if targets.cancel.is_some_and(CancelTokenPort::is_cancelled) {
            return Err(AttemptFailure::Provider(SolenError::Cancelled {
                component: "providers",
            }));
        }

        let guard = self.budget.as_ref().filter(|guard| guard.enabled());
        let admission = match guard {
            Some(guard) => Some(
                guard
                    .admit(
                        request,
                        &endpoint.id,
                        model,
                        self.time_source.as_ref(),
                        turn,
                    )
                    .await
                    .map_err(AttemptFailure::Budget)?,
            ),
            None => None,
        };

        if targets.cancel.is_some_and(CancelTokenPort::is_cancelled) {
            self.release_admission(guard, admission.as_ref(), &endpoint.id)
                .await;
            return Err(AttemptFailure::Provider(SolenError::Cancelled {
                component: "providers",
            }));
        }
        let api_key = match self.resolve_api_key(endpoint).await {
            Ok(key) => key,
            Err(err) => {
                self.release_admission(guard, admission.as_ref(), &endpoint.id)
                    .await;
                return Err(AttemptFailure::Provider(err));
            }
        };
        let effective_request = match &admission {
            Some(admission) => admission.capped_request(request),
            None => request.clone(),
        };
        let built_req = match stream::encode_candidate_request(
            client,
            endpoint,
            model,
            &effective_request,
            api_key.as_ref(),
        ) {
            Ok(built_req) => built_req,
            Err(err) => {
                self.release_admission(guard, admission.as_ref(), &endpoint.id)
                    .await;
                return Err(AttemptFailure::Provider(err));
            }
        };
        if targets.cancel.is_some_and(CancelTokenPort::is_cancelled) {
            self.release_admission(guard, admission.as_ref(), &endpoint.id)
                .await;
            return Err(AttemptFailure::Provider(SolenError::Cancelled {
                component: "providers",
            }));
        }

        // From dispatch onward the request may have reached the wire: unknown outcomes stay counted.
        let dispatched =
            stream::dispatch_and_stream(client, built_req, endpoint, model, targets).await;
        match dispatched {
            Ok(response) => {
                if let (Some(guard), Some(admission)) = (guard, admission.as_ref()) {
                    let actual = usage_tokens(response.usage);
                    if let Err(err) = guard
                        .settle(admission.attempt_id(), actual, self.time_source.as_ref())
                        .await
                    {
                        aster_forge_logging::error!(
                            provider = %endpoint.id,
                            error_kind = err.kind().as_str(),
                            "token budget settlement failed after upstream success; failing closed"
                        );
                        return Err(AttemptFailure::Budget(budget_denied(BUDGET_REJECTED_CODE)));
                    }
                }
                Ok(response)
            }
            Err(err) => {
                if let (Some(guard), Some(admission)) = (guard, admission.as_ref())
                    && let Err(settle_err) = guard
                        .settle(admission.attempt_id(), None, self.time_source.as_ref())
                        .await
                {
                    aster_forge_logging::error!(
                        provider = %endpoint.id,
                        error_kind = settle_err.kind().as_str(),
                        "token budget unresolved settlement failed after upstream error"
                    );
                }
                Err(AttemptFailure::Provider(err))
            }
        }
    }

    fn classify_attempt_outcome(
        &self,
        endpoint_id: &str,
        attempt_idx: usize,
        outcome: Result<LlmResponse, AttemptFailure>,
        delta_state: &StreamDeltaState,
    ) -> AttemptAction {
        match outcome {
            Ok(response) => {
                self.record_breaker_success(endpoint_id);
                AttemptAction::Succeeded(response)
            }
            Err(AttemptFailure::Budget(err)) => {
                // Budget denial is local policy: no breaker fault, no failover, free probe.
                self.release_breaker_probe(endpoint_id);
                aster_forge_logging::warn!(
                    provider = %endpoint_id,
                    reason = budget_rejection_reason(&err),
                    "token budget rejected attempt; preserving breaker state without failover"
                );
                AttemptAction::Stop(err)
            }
            Err(AttemptFailure::Provider(err)) => {
                let kind = err.kind();
                if kind == ErrorKind::Cancelled {
                    self.release_breaker_probe(endpoint_id);
                    return AttemptAction::Stop(err);
                }
                self.record_breaker_error(endpoint_id, kind);
                if delta_state.delivered_visible_delta() {
                    // RFC 0004 R-M4: never splice another candidate after visible output.
                    aster_forge_logging::warn!(
                        provider = %endpoint_id,
                        attempt = attempt_idx,
                        error_kind = kind.as_str(),
                        "stream interrupted after visible delta; failover refused"
                    );
                    return AttemptAction::Stop(err);
                }
                if !kind.is_retryable() {
                    // Permanent / PolicyDenied errors fail fast without touching fallbacks.
                    aster_forge_logging::warn!(
                        provider = %endpoint_id,
                        error_kind = kind.as_str(),
                        "provider failed permanently; fail-fast without fallback"
                    );
                    return AttemptAction::Stop(err);
                }
                aster_forge_logging::warn!(
                    provider = %endpoint_id,
                    attempt = attempt_idx,
                    "provider transient failure; failing over to next candidate"
                );
                AttemptAction::Failover(err)
            }
        }
    }

    async fn release_admission(
        &self,
        guard: Option<&BudgetGuard>,
        admission: Option<&BudgetAdmission>,
        provider_id: &str,
    ) {
        if let (Some(guard), Some(admission)) = (guard, admission)
            && let Err(err) = guard
                .release(admission.attempt_id(), self.time_source.as_ref())
                .await
        {
            aster_forge_logging::error!(
                provider = %provider_id,
                error_kind = err.kind().as_str(),
                "token budget release failed before upstream dispatch"
            );
        }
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
            let delta_state = StreamDeltaState::new();
            let mut turn_budget = TurnBudgetState::default();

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

                delta_state.reset();
                let targets = StreamTargets {
                    sink,
                    cancel,
                    delta_state: &delta_state,
                };
                let outcome = self
                    .run_attempt(&client, endpoint, model, request, targets, &mut turn_budget)
                    .await;
                let action =
                    self.classify_attempt_outcome(&endpoint.id, attempt_idx, outcome, &delta_state);
                match action {
                    AttemptAction::Succeeded(response) => return Ok(response),
                    AttemptAction::Stop(err) => return Err(err),
                    AttemptAction::Failover(err) => {
                        last_transient = Some(err);
                        if attempt_idx.saturating_add(1) < candidates.len()
                            && self.base_backoff_ms > 0
                        {
                            let jitter_ms =
                                deterministic_jitter_ms(self.base_backoff_ms, attempt_idx);
                            stream::sleep_cancellable(Duration::from_millis(jitter_ms), cancel)
                                .await?;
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

fn budget_rejection_reason(err: &SolenError) -> &'static str {
    match err {
        SolenError::PolicyDenied { reason, .. } => reason,
        SolenError::Transient { .. }
        | SolenError::Permanent { .. }
        | SolenError::Timeout { .. }
        | SolenError::Cancelled { .. }
        | SolenError::Internal { .. } => BUDGET_REJECTED_CODE,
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

//! Logical model alias routing, ordered failover, circuit-breaker gating, and per-attempt budget
//! admission (R-M3 / R-M4 / D2-A / M9).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aster_forge_http::HttpClient;
use aster_forge_utils::time::{SystemClock, TimeSource};
use serde::{Deserialize, Serialize};
use solen_core::config::{
    BudgetConfig, ConfigError, ModelRouteCandidate, ProviderEndpointConfig, ProviderProtocol,
    SolenConfig, is_valid_secret_ref, parse_env_var_ref,
};
use solen_core::content::ContentBlock;
use solen_core::error::{ErrorKind, SolenError};
use solen_core::ports::{
    BUDGET_REJECTED_CODE, BoxFuture, BudgetMetricsPort, CancelTokenPort, LlmGeneration,
    LlmProviderPort, LlmRequest, LlmResponse, LlmStreamSink, MonotonicClock, NoopBudgetMetrics,
    ReadinessProbe, SecretStore, StreamDeltaState, SystemMonotonicClock, TokenBudgetPort,
};
use tokio_util::sync::CancellationToken;

use crate::ProviderBuildError;
use crate::breaker::{BreakerPermit, CircuitBreaker, CircuitState};
use crate::budget_guard::{
    BudgetAdmission, BudgetGuard, PendingSettlement, TurnBudgetState, with_output_ceiling,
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
    /// Local budget policy rejection; preserves breaker state and never fails over.
    Budget(SolenError),
    /// Budget ledger fault; aborts routing immediately without failover.
    Ledger {
        /// Ledger error returned to the caller.
        error: SolenError,
        /// Provider fault observed before the ledger error, when any.
        provider_fault: Option<ErrorKind>,
    },
    /// Upstream provider failure eligible for breaker recording and failover.
    Provider(SolenError),
}

/// Next router step after one candidate attempt completes.
enum AttemptAction {
    Succeeded(LlmGeneration),
    Failover(SolenError),
    Stop(SolenError),
}

/// RAII permit binding one attempt to its breaker generation and optional half-open probe.
///
/// The guard is never disarmed before its outcome is reported: normal completion consumes it via
/// `record_success` / `record_failure`, neutral exits release only the probe this permit owns,
/// and dropping the attempt future releases only a matching `HalfOpen` probe.
struct BreakerPermitGuard {
    breakers: Arc<Mutex<BTreeMap<String, CircuitBreaker>>>,
    permit: BreakerPermit,
    settled: bool,
}

impl BreakerPermitGuard {
    fn record_success(mut self) {
        self.settled = true;
        if let Ok(mut guard) = self.breakers.lock()
            && let Some(breaker) = guard.get_mut(&self.permit.provider_id)
        {
            breaker.record_permit_success(&self.permit);
        }
    }

    fn record_failure(mut self, kind: ErrorKind) {
        self.settled = true;
        if let Ok(mut guard) = self.breakers.lock()
            && let Some(breaker) = guard.get_mut(&self.permit.provider_id)
        {
            breaker.record_permit_error(&self.permit, kind);
        }
    }

    fn release_neutral(mut self) {
        self.settled = true;
        if let Ok(mut guard) = self.breakers.lock()
            && let Some(breaker) = guard.get_mut(&self.permit.provider_id)
        {
            breaker.release_permit(&self.permit);
        }
    }
}

impl Drop for BreakerPermitGuard {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        if let Ok(mut guard) = self.breakers.lock()
            && let Some(breaker) = guard.get_mut(&self.permit.provider_id)
        {
            breaker.release_permit(&self.permit);
        }
    }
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
    monotonic: Arc<dyn MonotonicClock>,
    base_backoff_ms: u64,
    budget: Option<BudgetGuard>,
    budget_metrics: Arc<dyn BudgetMetricsPort>,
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
            monotonic: Arc::new(SystemMonotonicClock::new()),
            base_backoff_ms: 50,
            budget: None,
            budget_metrics: Arc::new(NoopBudgetMetrics),
        }
    }

    /// Constructs a live HTTP/SSE [`ProviderRouter`] from validated configuration, optional
    /// [`SecretStore`], and injected [`TimeSource`].
    ///
    /// The shared pool bounds connection establishment and disables any whole-exchange deadline;
    /// first-byte and per-frame read-idle bounds are applied per attempt around each wait.
    ///
    /// # Errors
    /// Returns [`ProviderBuildError`] for invalid routes or HTTP client construction failure.
    pub fn from_config(
        providers: &[ProviderEndpointConfig],
        models: &BTreeMap<String, Vec<ModelRouteCandidate>>,
        secrets: Option<Arc<dyn SecretStore>>,
        time_source: Arc<dyn TimeSource>,
    ) -> Result<Self, ProviderBuildError> {
        Self::from_config_with_clock(
            providers,
            models,
            secrets,
            time_source,
            Arc::new(SystemMonotonicClock::new()),
        )
    }

    /// Uses a separate monotonic clock for all breaker cooldowns, including later registrations.
    ///
    /// # Errors
    /// Returns [`ProviderBuildError`] for invalid routes or HTTP client construction failure.
    pub fn from_config_with_clock(
        providers: &[ProviderEndpointConfig],
        models: &BTreeMap<String, Vec<ModelRouteCandidate>>,
        secrets: Option<Arc<dyn SecretStore>>,
        time_source: Arc<dyn TimeSource>,
        monotonic: Arc<dyn MonotonicClock>,
    ) -> Result<Self, ProviderBuildError> {
        SolenConfig::validate_provider_routes(providers, models)?;
        crate::validate_provider_urls(providers)?;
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
            monotonic,
            base_backoff_ms: 50,
            budget: None,
            budget_metrics: Arc::new(NoopBudgetMetrics),
        };
        for endpoint in providers {
            router.install_endpoint(endpoint.clone());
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

    /// Attaches the rejection metrics sink recorded on every budget policy denial.
    #[must_use]
    pub fn with_budget_metrics(mut self, metrics: Arc<dyn BudgetMetricsPort>) -> Self {
        self.budget_metrics = metrics;
        self
    }

    /// Registers a static provider descriptor (preserving Phase 0.5 API).
    pub fn register(&mut self, descriptor: ProviderDescriptor) {
        self.descriptors.push(descriptor);
        self.descriptors.sort_by_key(|item| item.priority);
    }

    /// Registers a live HTTP/SSE provider endpoint together with its independent circuit breaker.
    ///
    /// # Errors
    /// Rejects invalid endpoints before changing the current registration.
    pub fn register_endpoint(
        &mut self,
        endpoint: ProviderEndpointConfig,
    ) -> Result<(), ConfigError> {
        let mut table = self.endpoints.clone();
        table.insert(endpoint.id.clone(), endpoint.clone());
        let endpoints = table.into_values().collect::<Vec<_>>();
        SolenConfig::validate_provider_routes(&endpoints, &self.routes)?;
        crate::validate_provider_urls(&endpoints)?;
        self.install_endpoint(endpoint);
        Ok(())
    }

    fn install_endpoint(&mut self, endpoint: ProviderEndpointConfig) {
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

        let breaker = CircuitBreaker::with_clock(
            endpoint.breaker_failure_threshold,
            endpoint.breaker_cooldown_secs,
            Arc::clone(&self.monotonic),
        );
        if let Ok(mut guard) = self.breakers.lock() {
            guard.insert(endpoint.id.clone(), breaker);
        }
        self.endpoints.insert(endpoint.id.clone(), endpoint);
    }

    /// Configures an ordered candidate chain for a logical model alias (for example `default`, `fast`, `vision`).
    ///
    /// # Errors
    /// Rejects the entire update if any candidate is invalid.
    pub fn set_model_route(
        &mut self,
        alias: impl Into<String>,
        candidates: Vec<ModelRouteCandidate>,
    ) -> Result<(), ConfigError> {
        let mut update = self.routes.clone();
        update.insert(alias.into(), candidates);
        let endpoints = self.endpoints.values().cloned().collect::<Vec<_>>();
        SolenConfig::validate_provider_routes(&endpoints, &update)?;
        self.routes = update;
        Ok(())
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
        if let Some(entries) = self.routes.get(alias) {
            return entries
                .iter()
                .map(|candidate| {
                    let ep = self.endpoints.get(&candidate.provider_id)?;
                    Some((ep.clone(), candidate.resolve_model(ep)?.to_owned()))
                })
                .collect::<Option<Vec<_>>>()
                .unwrap_or_default();
        }
        // Only the implicit default may use endpoint priority without a configured chain.
        if alias != "default" {
            return Vec::new();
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
        let Some(raw_ref) = endpoint.api_key_ref.as_deref() else {
            return Ok(None);
        };
        let key_ref = raw_ref.trim();
        if key_ref.is_empty() {
            return Err(SolenError::Permanent {
                component: "providers",
                detail: "configured secret reference must not be blank".to_owned(),
            });
        }
        let env_var = parse_env_var_ref(key_ref);
        if key_ref.starts_with("${") && env_var.is_none() {
            return Err(SolenError::Permanent {
                component: "providers",
                detail: "invalid environment secret reference".to_owned(),
            });
        }
        // Only env references allow padding. Trimming a database name could select a different key.
        if env_var.is_none() && !is_valid_secret_ref(raw_ref) {
            return Err(SolenError::Permanent {
                component: "providers",
                detail: "invalid provider secret name".to_owned(),
            });
        }
        if let Some(store) = &self.secrets {
            let resolved = store.resolve(key_ref).await?;
            if resolved
                .as_ref()
                .is_none_or(|key| key.expose().trim().is_empty())
            {
                return Err(SolenError::Permanent {
                    component: "providers",
                    detail: format!("missing configured secret for provider '{}'", endpoint.id),
                });
            }
            return Ok(resolved);
        }
        if let Some(env_var) = env_var {
            if let Ok(val) = std::env::var(env_var)
                && !val.trim().is_empty()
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

    async fn encode_and_admit(
        &self,
        guard: Option<&BudgetGuard>,
        endpoint: &ProviderEndpointConfig,
        model: &str,
        request: &LlmRequest,
        turn: Option<&TurnBudgetState>,
    ) -> Result<(stream::PreparedWire, Option<BudgetAdmission>), AttemptFailure> {
        match (guard, turn) {
            (Some(guard), Some(turn_state)) => {
                let ceiling = guard
                    .precheck_request(request)
                    .map_err(AttemptFailure::Budget)?;
                let effective_request = with_output_ceiling(request, ceiling);
                let wire = stream::encode_wire_payload(endpoint, model, &effective_request)
                    .map_err(AttemptFailure::Provider)?;
                let admission = guard
                    .admit(
                        ceiling,
                        wire.body_bytes.len(),
                        effective_request.messages.len(),
                        &endpoint.id,
                        model,
                        self.time_source.as_ref(),
                        turn_state,
                    )
                    .await
                    .map_err(AttemptFailure::Budget)?;
                Ok((wire, Some(admission)))
            }
            (Some(_), None) => Err(AttemptFailure::Ledger {
                error: SolenError::Internal {
                    component: "providers",
                    detail: "token budget turn state missing".to_owned(),
                },
                provider_fault: None,
            }),
            (None, _) => {
                let wire = stream::encode_wire_payload(endpoint, model, request)
                    .map_err(AttemptFailure::Provider)?;
                Ok((wire, None))
            }
        }
    }

    async fn run_attempt(
        &self,
        client: &HttpClient,
        endpoint: &ProviderEndpointConfig,
        model: &str,
        request: &LlmRequest,
        targets: StreamTargets<'_>,
        turn: Option<&TurnBudgetState>,
    ) -> Result<LlmGeneration, AttemptFailure> {
        if targets.cancel.is_some_and(CancelTokenPort::is_cancelled) {
            return Err(AttemptFailure::Provider(SolenError::Cancelled {
                component: "providers",
            }));
        }

        let api_key = match self.resolve_api_key(endpoint).await {
            Ok(key) => key,
            Err(err) => return Err(AttemptFailure::Provider(err)),
        };

        let active_guard = self.budget.as_ref().filter(|guard| guard.enabled());
        let (wire, admission) = self
            .encode_and_admit(active_guard, endpoint, model, request, turn)
            .await?;
        let mut pending = match (active_guard, admission, turn) {
            (Some(guard), Some(mut admitted), Some(turn_state)) => Some(PendingSettlement::new(
                guard.clone(),
                &mut admitted,
                Arc::clone(&self.time_source),
                Some(turn_state.clone()),
            )),
            _ => None,
        };

        if targets.cancel.is_some_and(CancelTokenPort::is_cancelled) {
            let cancelled = SolenError::Cancelled {
                component: "providers",
            };
            return Err(self
                .abort_before_dispatch(pending, cancelled, &endpoint.id)
                .await);
        }
        let built_req = match stream::build_http_request(client, endpoint, &wire, api_key.as_ref())
        {
            Ok(built_req) => built_req,
            Err(err) => {
                return Err(self.abort_before_dispatch(pending, err, &endpoint.id).await);
            }
        };
        if targets.cancel.is_some_and(CancelTokenPort::is_cancelled) {
            let cancelled = SolenError::Cancelled {
                component: "providers",
            };
            return Err(self
                .abort_before_dispatch(pending, cancelled, &endpoint.id)
                .await);
        }

        // From dispatch onward the request may have reached the wire: unknown outcomes stay counted.
        if let Some(settlement) = pending.as_mut() {
            settlement.mark_dispatched();
        }
        let dispatched =
            stream::dispatch_and_stream(client, built_req, endpoint, model, targets).await;
        match dispatched {
            Ok(outcome) => {
                if let Some(settlement) = pending
                    && let Err(ledger_err) = settlement.settle(outcome.usage_tokens).await
                {
                    aster_forge_logging::error!(
                        provider = %endpoint.id,
                        error_kind = ledger_err.kind().as_str(),
                        "token budget settlement failed after upstream success; stopping route"
                    );
                    return Err(AttemptFailure::Ledger {
                        error: ledger_err,
                        provider_fault: None,
                    });
                }
                Ok(outcome.generation)
            }
            Err(dispatch_err) => {
                if let Some(settlement) = pending
                    && let Err(ledger_err) = settlement.settle(dispatch_err.usage_tokens).await
                {
                    aster_forge_logging::error!(
                        provider = %endpoint.id,
                        error_kind = ledger_err.kind().as_str(),
                        "token budget settlement failed after upstream error; stopping route"
                    );
                    return Err(AttemptFailure::Ledger {
                        error: ledger_err,
                        provider_fault: Some(dispatch_err.error.kind()),
                    });
                }
                Err(AttemptFailure::Provider(dispatch_err.error))
            }
        }
    }

    async fn abort_before_dispatch(
        &self,
        pending: Option<PendingSettlement>,
        fallback: SolenError,
        endpoint_id: &str,
    ) -> AttemptFailure {
        if let Some(settlement) = pending {
            match settlement.release().await {
                Ok(()) => AttemptFailure::Provider(fallback),
                Err(ledger_err) => {
                    aster_forge_logging::error!(
                        provider = %endpoint_id,
                        error_kind = ledger_err.kind().as_str(),
                        "token budget release failed before upstream dispatch; stopping route"
                    );
                    AttemptFailure::Ledger {
                        error: ledger_err,
                        provider_fault: None,
                    }
                }
            }
        } else {
            AttemptFailure::Provider(fallback)
        }
    }

    fn classify_attempt_outcome(
        &self,
        endpoint_id: &str,
        attempt_idx: usize,
        outcome: Result<LlmGeneration, AttemptFailure>,
        delta_state: &StreamDeltaState,
        probe_guard: BreakerPermitGuard,
    ) -> AttemptAction {
        match outcome {
            Ok(response) => {
                probe_guard.record_success();
                AttemptAction::Succeeded(response)
            }
            Err(AttemptFailure::Budget(err)) => {
                // Budget denial is local policy: no breaker fault, no failover, free own probe.
                probe_guard.release_neutral();
                let reason = budget_rejection_reason(&err);
                self.budget_metrics.record_budget_rejection(reason);
                aster_forge_logging::warn!(
                    provider = %endpoint_id,
                    reason,
                    "token budget rejected attempt; preserving breaker state without failover"
                );
                AttemptAction::Stop(err)
            }
            Err(AttemptFailure::Ledger {
                error,
                provider_fault,
            }) => {
                match provider_fault {
                    Some(kind) => probe_guard.record_failure(kind),
                    None => probe_guard.release_neutral(),
                }
                aster_forge_logging::error!(
                    provider = %endpoint_id,
                    error_kind = error.kind().as_str(),
                    "token budget ledger operation failed; stopping route without failover"
                );
                AttemptAction::Stop(error)
            }
            Err(AttemptFailure::Provider(err)) => {
                let kind = err.kind();
                if kind == ErrorKind::Cancelled {
                    probe_guard.release_neutral();
                    return AttemptAction::Stop(err);
                }
                probe_guard.record_failure(kind);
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

    fn acquire_breaker_probe(&self, provider_id: &str) -> Option<BreakerPermitGuard> {
        let permit = match self.breakers.lock() {
            Ok(mut guard) => match guard.get_mut(provider_id) {
                Some(breaker) => breaker.acquire(provider_id)?,
                None => BreakerPermit {
                    provider_id: provider_id.to_owned(),
                    is_half_open: false,
                    generation: 0,
                    probe_id: None,
                },
            },
            Err(_) => return None,
        };
        Some(BreakerPermitGuard {
            breakers: Arc::clone(&self.breakers),
            permit,
            settled: false,
        })
    }
}

impl LlmProviderPort for ProviderRouter {
    fn has_model_alias(&self, alias: &str) -> bool {
        self.routes.contains_key(alias) && !self.route_candidates(alias).is_empty()
    }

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
            self.complete_generation(request, sink, cancel)
                .await?
                .into_complete()
        })
    }

    fn complete_generation<'a>(
        &'a self,
        request: &'a LlmRequest,
        sink: Option<&'a dyn LlmStreamSink>,
        cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<LlmGeneration, SolenError>> {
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
            let turn_budget = self
                .budget
                .as_ref()
                .filter(|guard| guard.enabled())
                .map(|guard| guard.turn_state(request));

            for (attempt_idx, (endpoint, model)) in candidates.iter().enumerate() {
                if cancel.is_some_and(CancelTokenPort::is_cancelled) {
                    return Err(SolenError::Cancelled {
                        component: "providers",
                    });
                }
                let Some(probe_guard) = self.acquire_breaker_probe(&endpoint.id) else {
                    skipped_open_count = skipped_open_count.saturating_add(1);
                    aster_forge_logging::debug!(
                        provider = %endpoint.id,
                        "skipping provider with open circuit breaker"
                    );
                    continue;
                };

                delta_state.reset();
                let targets = StreamTargets {
                    sink,
                    cancel,
                    delta_state: &delta_state,
                };
                let outcome = self
                    .run_attempt(
                        &client,
                        endpoint,
                        model,
                        request,
                        targets,
                        turn_budget.as_ref(),
                    )
                    .await;
                let action = self.classify_attempt_outcome(
                    &endpoint.id,
                    attempt_idx,
                    outcome,
                    &delta_state,
                    probe_guard,
                );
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
        match self.breakers.lock() {
            Ok(mut guard) => guard.values_mut().any(CircuitBreaker::can_accept),
            Err(_) => false,
        }
    }
}

fn budget_rejection_reason(err: &SolenError) -> &'static str {
    match err {
        SolenError::PolicyDenied { reason, .. } => reason,
        SolenError::Chat(_)
        | SolenError::Transient { .. }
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

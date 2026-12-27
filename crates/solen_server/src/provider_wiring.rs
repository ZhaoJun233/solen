//! Runtime LLM router assembly: wires secrets, the D2-A token budget guard, and ledger retention.

use std::sync::Arc;
use std::time::Duration;

use aster_forge_metrics::{BoundCounter, MetricDescriptor, MetricsProvider, ProductCounter};
use aster_forge_utils::time::TimeSource;
use solen_core::config::SolenConfig;
use solen_core::ports::{
    BUDGET_EXHAUSTED_CODE, BUDGET_REJECTED_CODE, BUDGET_UNBOUNDED_INPUT_CODE, BudgetMetricsPort,
    BudgetPruneRequest, SecretStore, TokenBudgetPort,
};
use solen_providers::{ProviderBuildError, ProviderRouter};
use solen_storage::SolenStorage;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::{RuntimeClocks, ServerError};

/// Interval between expired budget-ledger prune sweeps while `solend` runs.
const BUDGET_PRUNE_INTERVAL: Duration = Duration::from_hours(1);

/// Builds the Prometheus provider together with the RFC 0004 §3.4.4 budget rejection counter.
///
/// # Errors
/// Returns [`ServerError::Metrics`] when the Prometheus provider or counter registration fails.
pub(crate) fn build_metrics() -> Result<(MetricsProvider, ServerBudgetMetrics), ServerError> {
    let metrics = MetricsProvider::builder()
        .with_prometheus()
        .map_err(|err| ServerError::Metrics(err.to_string()))?
        .build()
        .map_err(|err| ServerError::Metrics(err.to_string()))?;
    let budget_metrics = ServerBudgetMetrics::register(&metrics)?;
    Ok((metrics, budget_metrics))
}

/// Prometheus-backed [`BudgetMetricsPort`] exporting `solen_budget_rejections_total{reason=...}`.
#[derive(Clone)]
pub(crate) struct ServerBudgetMetrics {
    counter: ProductCounter,
    exhausted: BoundCounter,
    unbounded_input: BoundCounter,
    rejected: BoundCounter,
}

impl ServerBudgetMetrics {
    /// Registers the labeled rejection counter on `metrics` and initializes known reason series.
    ///
    /// # Errors
    /// Returns [`ServerError::Metrics`] when the descriptor is rejected or no handle is returned.
    pub(crate) fn register(metrics: &MetricsProvider) -> Result<Self, ServerError> {
        let descriptor = MetricDescriptor::counter(
            "solen",
            "budget_rejections",
            "Total token budget rejections by stable reason code.",
            &["reason"],
        )
        .with_unit("{rejection}");
        let mut handles = metrics
            .register_batch(&[descriptor])
            .map_err(|err| ServerError::Metrics(err.to_string()))?;
        let handle = handles.pop().ok_or_else(|| {
            ServerError::Metrics("budget rejection metric handle missing".to_owned())
        })?;
        let counter = ProductCounter::from_handle(handle)
            .map_err(|err| ServerError::Metrics(err.to_string()))?;
        let initialize = |reason| {
            let bound = counter.bind(&[reason]);
            bound.inc(0);
            bound
        };
        Ok(Self {
            exhausted: initialize(BUDGET_EXHAUSTED_CODE),
            unbounded_input: initialize(BUDGET_UNBOUNDED_INPUT_CODE),
            rejected: initialize(BUDGET_REJECTED_CODE),
            counter,
        })
    }
}

impl BudgetMetricsPort for ServerBudgetMetrics {
    fn record_budget_rejection(&self, reason: &'static str) {
        match reason {
            BUDGET_EXHAUSTED_CODE => self.exhausted.inc(1),
            BUDGET_UNBOUNDED_INPUT_CODE => self.unbounded_input.inc(1),
            BUDGET_REJECTED_CODE => self.rejected.inc(1),
            _ => self.counter.bind(&[reason]).inc(1),
        }
    }
}

/// Builds the live [`ProviderRouter`] and attaches the budget guard only when a daily hard limit
/// is configured, so the default `[budget]` `None` path performs zero ledger work.
///
/// The `budget_metrics` handle is registered on the Prometheus provider by [`build_metrics`] and
/// attached to every rejection recorded by the router.
///
/// # Errors
/// Returns [`ServerError`] when metrics initialization or provider client construction fails.
pub(crate) fn build_router_and_metrics(
    config: &SolenConfig,
    storage: &Arc<SolenStorage>,
    clocks: &RuntimeClocks,
) -> Result<(ProviderRouter, MetricsProvider), ServerError> {
    let (metrics, budget_metrics) = build_metrics()?;
    let router = build_provider_router(config, storage, clocks, budget_metrics)?;
    Ok((router, metrics))
}

/// Builds the live [`ProviderRouter`] and attaches the budget guard only when a daily hard limit
/// is configured, so the default `[budget]` `None` path performs zero ledger work.
///
/// # Errors
/// Returns [`ProviderBuildError`] when the shared HTTP client cannot be constructed.
pub(crate) fn build_provider_router(
    config: &SolenConfig,
    storage: &Arc<SolenStorage>,
    clocks: &RuntimeClocks,
    budget_metrics: ServerBudgetMetrics,
) -> Result<ProviderRouter, ProviderBuildError> {
    let mut router = ProviderRouter::from_config_with_clock(
        &config.providers,
        &config.models,
        Some(Arc::clone(storage) as Arc<dyn SecretStore>),
        clocks.wall.clone(),
        clocks.monotonic.clone(),
    )?
    .with_budget_metrics(Arc::new(budget_metrics));
    if config.budget.is_enabled() {
        router = router.with_budget_guard(
            Arc::clone(storage) as Arc<dyn TokenBudgetPort>,
            config.budget.clone(),
        );
    }
    Ok(router)
}

/// Handle for the periodic token-budget ledger retention task (RFC 0004 §3.3.7).
pub(crate) struct BudgetPruner {
    cancel: CancellationToken,
    handle: JoinHandle<()>,
}

impl BudgetPruner {
    /// Cancels the maintenance loop and waits for any in-flight prune transaction to finish.
    pub(crate) async fn stop(self) {
        self.cancel.cancel();
        if let Err(err) = self.handle.await {
            let reason = if err.is_panic() { "panic" } else { "cancelled" };
            aster_forge_logging::warn!(
                reason,
                "token budget ledger pruner terminated unexpectedly"
            );
        }
    }
}

/// Starts the hourly retention pruner only when budgeting is enabled, so the default disabled
/// configuration performs no ledger work at all.
pub(crate) fn start_pruner(
    config: &SolenConfig,
    storage: &Arc<SolenStorage>,
    time_source: &Arc<dyn TimeSource>,
    shutdown: &CancellationToken,
) -> Option<BudgetPruner> {
    if !config.budget.is_enabled() {
        return None;
    }
    let retention_days = config.budget.ledger_retention_days;
    let cancel = shutdown.child_token();
    let task_cancel = cancel.clone();
    let storage = Arc::clone(storage);
    let time_source = Arc::clone(time_source);
    let handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(BUDGET_PRUNE_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                () = task_cancel.cancelled() => break,
                _ = ticker.tick() => {
                    let request = BudgetPruneRequest {
                        now_unix: now_unix(&*time_source),
                        retention_days,
                    };
                    match storage.prune_expired(&request).await {
                        Ok(deleted) if deleted > 0 => aster_forge_logging::info!(
                            deleted,
                            retention_days,
                            "pruned expired token budget ledger rows"
                        ),
                        Ok(_deleted) => {}
                        Err(err) => aster_forge_logging::warn!(
                            error_kind = err.kind().as_str(),
                            "token budget ledger prune failed"
                        ),
                    }
                }
            }
        }
    });
    Some(BudgetPruner { cancel, handle })
}

#[expect(
    clippy::disallowed_methods,
    reason = "solen_server has no aster_forge_db dependency; reads the injected TimeSource directly"
)]
fn now_unix(time_source: &dyn TimeSource) -> i64 {
    time_source.now().timestamp()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use aster_forge_metrics::MetricsProvider;
    use solen_core::ports::{
        BUDGET_EXHAUSTED_CODE, BUDGET_REJECTED_CODE, BUDGET_UNBOUNDED_INPUT_CODE, BudgetMetricsPort,
    };

    use super::{ServerBudgetMetrics, build_metrics};

    async fn export(provider: &MetricsProvider) -> String {
        provider
            .export_prometheus(Duration::from_secs(5))
            .await
            .expect("prometheus export")
    }

    #[tokio::test]
    async fn budget_rejection_counter_exports_series_and_increments_by_reason() {
        let (provider, metrics) = build_metrics().expect("build metrics");
        let initial = export(&provider).await;
        assert!(
            initial.contains(r#"solen_budget_rejections_total{reason="budget_exhausted"} 0"#),
            "{initial}"
        );
        assert!(
            initial.contains(r#"solen_budget_rejections_total{reason="budget_unbounded_input"} 0"#),
            "{initial}"
        );
        assert!(
            initial.contains(r#"solen_budget_rejections_total{reason="budget_rejected"} 0"#),
            "{initial}"
        );

        metrics.record_budget_rejection(BUDGET_EXHAUSTED_CODE);
        metrics.record_budget_rejection(BUDGET_EXHAUSTED_CODE);
        metrics.record_budget_rejection(BUDGET_REJECTED_CODE);
        let body = export(&provider).await;
        assert!(
            body.contains(r#"solen_budget_rejections_total{reason="budget_exhausted"} 2"#),
            "{body}"
        );
        assert!(
            body.contains(r#"solen_budget_rejections_total{reason="budget_rejected"} 1"#),
            "{body}"
        );
        assert!(
            body.contains(r#"solen_budget_rejections_total{reason="budget_unbounded_input"} 0"#),
            "{body}"
        );
        provider
            .shutdown(Duration::from_secs(5))
            .await
            .expect("shutdown metrics");
    }

    #[tokio::test]
    async fn cloned_budget_metrics_share_the_registered_series() {
        let provider = MetricsProvider::builder()
            .with_prometheus()
            .expect("prometheus builder")
            .build()
            .expect("metrics provider");
        let metrics = ServerBudgetMetrics::register(&provider).expect("register counter");
        let clone = metrics.clone();
        clone.record_budget_rejection(BUDGET_UNBOUNDED_INPUT_CODE);
        let body = export(&provider).await;
        assert!(
            body.contains(r#"solen_budget_rejections_total{reason="budget_unbounded_input"} 1"#),
            "{body}"
        );
        provider
            .shutdown(Duration::from_secs(5))
            .await
            .expect("shutdown metrics");
    }
}

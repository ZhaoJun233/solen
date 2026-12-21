//! Runtime LLM router assembly: wires secrets, the D2-A token budget guard, and ledger retention.

use std::sync::Arc;
use std::time::Duration;

use aster_forge_utils::time::TimeSource;
use solen_core::config::SolenConfig;
use solen_core::ports::{BudgetPruneRequest, SecretStore, TokenBudgetPort};
use solen_providers::{ProviderBuildError, ProviderRouter};
use solen_storage::SolenStorage;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// Interval between expired budget-ledger prune sweeps while `solend` runs.
const BUDGET_PRUNE_INTERVAL: Duration = Duration::from_hours(1);

/// Builds the live [`ProviderRouter`] and attaches the budget guard only when a daily hard limit
/// is configured, so the default `[budget]` `None` path performs zero ledger work.
///
/// # Errors
/// Returns [`ProviderBuildError`] when the shared HTTP client cannot be constructed.
pub(crate) fn build_provider_router(
    config: &SolenConfig,
    storage: &Arc<SolenStorage>,
    time_source: Arc<dyn TimeSource>,
) -> Result<ProviderRouter, ProviderBuildError> {
    let mut router = ProviderRouter::from_config(
        &config.providers,
        &config.models,
        Some(Arc::clone(storage) as Arc<dyn SecretStore>),
        time_source,
    )?;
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

//! Runtime status projections: Linux RSS telemetry and the UTC daily token budget window.

use aster_forge_utils::time::TimeSource;
use solen_core::config::BudgetConfig;
use solen_core::error::SolenError;
use solen_core::ports::{
    BudgetWindowQuery, BudgetWindowSnapshot, ControlTokenBudget, TokenBudgetPort,
};

/// Parses the `VmRSS` value (KiB) from `/proc/self/status` content.
///
/// Returns `None` when the field is absent or malformed; callers must report `null`, not `0`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_vm_rss_kib(proc_status: &str) -> Option<u64> {
    for line in proc_status.lines() {
        let Some(rest) = line.strip_prefix("VmRSS:") else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let value = parts.next()?.parse::<u64>().ok()?;
        match parts.next() {
            None | Some("kB") => {
                if parts.next().is_some() {
                    return None;
                }
                return Some(value);
            }
            Some(_) => return None,
        }
    }
    None
}

/// Reads current resident set size in KiB on Linux; every other platform returns `None`.
#[cfg(target_os = "linux")]
pub(crate) fn current_rss_kib() -> Option<u64> {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| parse_vm_rss_kib(&status))
}

/// Non-Linux platforms do not expose `/proc/self/status`; never fabricate a value.
#[cfg(not(target_os = "linux"))]
pub(crate) const fn current_rss_kib() -> Option<u64> {
    None
}

/// Projects one frozen budget snapshot into the control-plane [`ControlTokenBudget`] DTO.
pub(crate) fn token_budget_from_snapshot(
    config: &BudgetConfig,
    snapshot: &BudgetWindowSnapshot,
) -> ControlTokenBudget {
    ControlTokenBudget {
        window_utc_day: snapshot.window_utc_day.clone(),
        daily_limit: snapshot.daily_limit_tokens,
        used_tokens: snapshot.used_tokens,
        reserved_tokens: snapshot.reserved_tokens,
        settled_tokens: snapshot.settled_tokens,
        unresolved_tokens: snapshot.unresolved_tokens,
        remaining_tokens: snapshot.remaining_tokens,
        active_reserved_attempts: snapshot.reserved_attempts,
        unresolved_attempts: snapshot.unsettled_attempts,
        per_turn_max_tokens: config.per_turn_max_tokens,
        max_output_tokens_per_call: config.per_call_max_output_tokens,
    }
}

/// Returns the active UTC window projection, or `None` without touching the ledger when disabled.
///
/// # Errors
/// Propagates ledger read errors so status fails closed instead of synthesizing zeros.
pub(crate) async fn project_token_budget(
    config: &BudgetConfig,
    time_source: &dyn TimeSource,
    port: &dyn TokenBudgetPort,
) -> Result<Option<ControlTokenBudget>, SolenError> {
    let Some(daily_limit) = config.daily_token_budget else {
        return Ok(None);
    };
    let window_utc_day = current_utc_day(time_source);
    let query = BudgetWindowQuery {
        window_utc_day,
        daily_limit_tokens: daily_limit,
    };
    let snapshot = port.window_snapshot(&query).await?;
    Ok(Some(token_budget_from_snapshot(config, &snapshot)))
}

#[expect(
    clippy::disallowed_methods,
    reason = "solen_server has no aster_forge_db dependency; reads the injected TimeSource directly"
)]
fn current_utc_day(time_source: &dyn TimeSource) -> String {
    time_source.now().format("%Y-%m-%d").to_string()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use aster_forge_utils::time::SystemClock;
    use solen_core::config::BudgetConfig;
    use solen_core::error::SolenError;
    use solen_core::ports::{
        BoxFuture, BudgetPruneRequest, BudgetReleaseOutcome, BudgetReleaseRequest,
        BudgetReserveOutcome, BudgetReserveRequest, BudgetSettleOutcome, BudgetSettleRequest,
        BudgetWindowQuery, BudgetWindowSnapshot, TokenBudgetPort,
    };

    use super::{parse_vm_rss_kib, project_token_budget, token_budget_from_snapshot};

    struct FixedBudgetPort {
        snapshot: BudgetWindowSnapshot,
        calls: AtomicUsize,
    }

    impl TokenBudgetPort for FixedBudgetPort {
        fn reserve_attempt<'a>(
            &'a self,
            _request: &'a BudgetReserveRequest,
        ) -> BoxFuture<'a, Result<BudgetReserveOutcome, SolenError>> {
            Box::pin(async { Err(unused()) })
        }

        fn settle_attempt<'a>(
            &'a self,
            _request: &'a BudgetSettleRequest,
        ) -> BoxFuture<'a, Result<BudgetSettleOutcome, SolenError>> {
            Box::pin(async { Err(unused()) })
        }

        fn release_attempt<'a>(
            &'a self,
            _request: &'a BudgetReleaseRequest,
        ) -> BoxFuture<'a, Result<BudgetReleaseOutcome, SolenError>> {
            Box::pin(async { Err(unused()) })
        }

        fn window_snapshot<'a>(
            &'a self,
            _query: &'a BudgetWindowQuery,
        ) -> BoxFuture<'a, Result<BudgetWindowSnapshot, SolenError>> {
            Box::pin(async move {
                let _ = self.calls.fetch_add(1, Ordering::AcqRel);
                Ok(self.snapshot.clone())
            })
        }

        fn prune_expired<'a>(
            &'a self,
            _request: &'a BudgetPruneRequest,
        ) -> BoxFuture<'a, Result<u64, SolenError>> {
            Box::pin(async { Err(unused()) })
        }
    }

    fn unused() -> SolenError {
        SolenError::Permanent {
            component: "test",
            detail: "unused budget port method".to_owned(),
        }
    }

    #[test]
    fn parses_vm_rss_kib_from_proc_status_samples_and_rejects_missing() {
        let sample = "Name:\tsolend\nUmask:\t0022\nVmPeak:\t  9000 kB\nVmRSS:\t  2048 kB\nRssAnon:\t512 kB\n";
        assert_eq!(parse_vm_rss_kib(sample), Some(2048));
        assert_eq!(parse_vm_rss_kib("VmRSS:\t512 kB\n"), Some(512));
        assert_eq!(parse_vm_rss_kib("VmRSS: 77\n"), Some(77));
        assert_eq!(parse_vm_rss_kib("Name:\tsolend\nVmSize:\t100 kB\n"), None);
        assert_eq!(parse_vm_rss_kib("VmRSS:\n"), None);
        assert_eq!(parse_vm_rss_kib("VmRSS:\tabc kB\n"), None);
        assert_eq!(parse_vm_rss_kib("VmRSS:\t12 MB\n"), None);
        assert_eq!(parse_vm_rss_kib("VmRSS:\t12 kB extra\n"), None);
        assert_eq!(parse_vm_rss_kib(""), None);
    }

    #[tokio::test]
    async fn budget_projection_is_none_when_disabled_and_filled_when_enabled() {
        let port = FixedBudgetPort {
            snapshot: BudgetWindowSnapshot {
                window_utc_day: "2026-12-21".to_owned(),
                daily_limit_tokens: 1_000,
                settled_tokens: 150,
                outstanding_tokens: 150,
                reserved_tokens: 100,
                unresolved_tokens: 50,
                used_tokens: 300,
                remaining_tokens: 700,
                reserved_attempts: 1,
                settled_attempts: 1,
                released_attempts: 0,
                unsettled_attempts: 1,
            },
            calls: AtomicUsize::new(0),
        };
        let disabled = BudgetConfig::default();
        assert!(
            project_token_budget(&disabled, &SystemClock, &port)
                .await
                .expect("disabled projection")
                .is_none()
        );
        assert_eq!(port.calls.load(Ordering::Acquire), 0);

        let enabled = BudgetConfig {
            daily_token_budget: Some(1_000),
            per_call_max_output_tokens: Some(256),
            per_turn_max_tokens: Some(500),
            ..BudgetConfig::default()
        };
        let projected = project_token_budget(&enabled, &SystemClock, &port)
            .await
            .expect("enabled projection")
            .expect("budget present");
        assert_eq!(port.calls.load(Ordering::Acquire), 1);
        assert_eq!(projected.daily_limit, 1_000);
        assert_eq!(projected.used_tokens, 300);
        assert_eq!(projected.settled_tokens, 150);
        assert_eq!(projected.reserved_tokens, 100);
        assert_eq!(projected.unresolved_tokens, 50);
        assert_eq!(projected.remaining_tokens, 700);
        assert_eq!(projected.active_reserved_attempts, 1);
        assert_eq!(projected.unresolved_attempts, 1);
        assert_eq!(projected.per_turn_max_tokens, Some(500));
        assert_eq!(projected.max_output_tokens_per_call, Some(256));
        assert_eq!(projected.window_utc_day.len(), 10);
    }

    #[test]
    fn pure_reserved_and_unresolved_snapshots_map_exactly() {
        let config = BudgetConfig {
            daily_token_budget: Some(500),
            ..BudgetConfig::default()
        };
        let reserved_only = BudgetWindowSnapshot {
            window_utc_day: "2026-12-21".to_owned(),
            daily_limit_tokens: 500,
            settled_tokens: 0,
            outstanding_tokens: 120,
            reserved_tokens: 120,
            unresolved_tokens: 0,
            used_tokens: 120,
            remaining_tokens: 380,
            reserved_attempts: 2,
            settled_attempts: 0,
            released_attempts: 0,
            unsettled_attempts: 0,
        };
        let projected = token_budget_from_snapshot(&config, &reserved_only);
        assert_eq!(projected.reserved_tokens, 120);
        assert_eq!(projected.unresolved_tokens, 0);
        assert_eq!(projected.active_reserved_attempts, 2);

        let unresolved_only = BudgetWindowSnapshot {
            outstanding_tokens: 90,
            reserved_tokens: 0,
            unresolved_tokens: 90,
            used_tokens: 90,
            remaining_tokens: 410,
            reserved_attempts: 0,
            unsettled_attempts: 1,
            ..reserved_only
        };
        let projected = token_budget_from_snapshot(&config, &unresolved_only);
        assert_eq!(projected.reserved_tokens, 0);
        assert_eq!(projected.unresolved_tokens, 90);
        assert_eq!(projected.unresolved_attempts, 1);
    }

    #[tokio::test]
    async fn mixed_unequal_reserved_and_unresolved_map_exactly() {
        let port = FixedBudgetPort {
            snapshot: BudgetWindowSnapshot {
                window_utc_day: "2026-12-21".to_owned(),
                daily_limit_tokens: 5_000,
                settled_tokens: 0,
                outstanding_tokens: 1_100,
                reserved_tokens: 1_000,
                unresolved_tokens: 100,
                used_tokens: 1_100,
                remaining_tokens: 3_900,
                reserved_attempts: 1,
                settled_attempts: 0,
                released_attempts: 0,
                unsettled_attempts: 1,
            },
            calls: AtomicUsize::new(0),
        };
        let config = BudgetConfig {
            daily_token_budget: Some(5_000),
            ..BudgetConfig::default()
        };
        let projected = project_token_budget(&config, &SystemClock, &port)
            .await
            .expect("projection")
            .expect("budget present");
        assert_eq!(
            projected
                .reserved_tokens
                .saturating_add(projected.unresolved_tokens),
            port.snapshot.outstanding_tokens
        );
        assert_eq!(projected.reserved_tokens, 1_000);
        assert_eq!(projected.unresolved_tokens, 100);
        assert_eq!(projected.active_reserved_attempts, 1);
        assert_eq!(projected.unresolved_attempts, 1);
        assert_eq!(projected.used_tokens, 1_100);
        let direct = token_budget_from_snapshot(&config, &port.snapshot);
        assert_eq!(direct, projected);
    }
}

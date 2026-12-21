//! Hard token budget configuration DTOs and Fail-Closed validation (RFC 0004 §3.1).

use serde::{Deserialize, Serialize};

use super::{ConfigError, SolenConfig};

const fn default_ledger_retention_days() -> u16 {
    30
}

/// Hard token budget settings under `[budget]` (disabled by default).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BudgetConfig {
    /// Total tokens allowed per UTC calendar day; `None` disables budgeting entirely.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daily_token_budget: Option<u64>,
    /// Forced per-attempt output ceiling mapped to the request `max_tokens` field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_call_max_output_tokens: Option<u32>,
    /// Hard ceiling on cumulative attempts within a single turn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_turn_max_tokens: Option<u64>,
    /// Retention window in days for settled/released ledger detail rows (`>= 1`).
    #[serde(default = "default_ledger_retention_days")]
    pub ledger_retention_days: u16,
}

impl Default for BudgetConfig {
    fn default() -> Self {
        Self {
            daily_token_budget: None,
            per_call_max_output_tokens: None,
            per_turn_max_tokens: None,
            ledger_retention_days: default_ledger_retention_days(),
        }
    }
}

impl BudgetConfig {
    /// Returns `true` only when the daily hard limit is configured.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.daily_token_budget.is_some()
    }
}

impl SolenConfig {
    pub(super) fn validate_budget(&self) -> Result<(), ConfigError> {
        let budget = &self.budget;
        if budget.daily_token_budget == Some(0) {
            return Err(ConfigError::InvalidBudgetSetting {
                detail: "daily_token_budget must be >= 1 when enabled".to_owned(),
            });
        }
        if budget.per_call_max_output_tokens == Some(0) {
            return Err(ConfigError::InvalidBudgetSetting {
                detail: "per_call_max_output_tokens must be >= 1 when set".to_owned(),
            });
        }
        if budget.per_turn_max_tokens == Some(0) {
            return Err(ConfigError::InvalidBudgetSetting {
                detail: "per_turn_max_tokens must be >= 1 when set".to_owned(),
            });
        }
        if budget.ledger_retention_days == 0 {
            return Err(ConfigError::InvalidBudgetSetting {
                detail: "ledger_retention_days must be >= 1".to_owned(),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::BudgetConfig;
    use crate::config::{ConfigError, PortPolicy, SolenConfig};

    #[test]
    fn budget_defaults_disabled_and_rejects_zero_limits() {
        let defaults = BudgetConfig::default();
        assert_eq!(defaults.daily_token_budget, None);
        assert_eq!(defaults.per_call_max_output_tokens, None);
        assert_eq!(defaults.per_turn_max_tokens, None);
        assert_eq!(defaults.ledger_retention_days, 30);
        assert!(!defaults.is_enabled());

        let parsed: SolenConfig = serde_json::from_str(r#"{"budget":{"daily_token_budget":1000}}"#)
            .expect("budget config");
        assert!(parsed.budget.is_enabled());
        assert_eq!(parsed.budget.ledger_retention_days, 30);
        assert!(
            parsed
                .validate_with_policy(PortPolicy::RequireExplicitPort)
                .is_ok()
        );

        let mut zero_daily = SolenConfig::default();
        zero_daily.budget.daily_token_budget = Some(0);
        assert!(matches!(
            zero_daily.validate_with_policy(PortPolicy::RequireExplicitPort),
            Err(ConfigError::InvalidBudgetSetting { .. })
        ));

        let mut zero_call = SolenConfig::default();
        zero_call.budget.per_call_max_output_tokens = Some(0);
        assert!(matches!(
            zero_call.validate_with_policy(PortPolicy::RequireExplicitPort),
            Err(ConfigError::InvalidBudgetSetting { .. })
        ));

        let mut zero_turn = SolenConfig::default();
        zero_turn.budget.per_turn_max_tokens = Some(0);
        assert!(matches!(
            zero_turn.validate_with_policy(PortPolicy::RequireExplicitPort),
            Err(ConfigError::InvalidBudgetSetting { .. })
        ));

        let mut zero_retention = SolenConfig::default();
        zero_retention.budget.ledger_retention_days = 0;
        assert!(matches!(
            zero_retention.validate_with_policy(PortPolicy::RequireExplicitPort),
            Err(ConfigError::InvalidBudgetSetting { .. })
        ));

        let unknown: Result<SolenConfig, _> =
            serde_json::from_str(r#"{"budget":{"daily_token_budget":1,"unknown":true}}"#);
        assert!(unknown.is_err());
    }
}

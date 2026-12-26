//! Hard token budget configuration DTOs and Fail-Closed validation (RFC 0004 §3.1).

use serde::{Deserialize, Serialize};

use super::{ConfigError, SolenConfig};

const fn default_ledger_retention_days() -> u16 {
    30
}

/// Hard token budget settings under `[budget]` (disabled by default).
/// The daily limit and per-call cap must be set together; only then may a turn limit be set.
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
        if budget.is_enabled() && budget.per_call_max_output_tokens.is_none() {
            return Err(ConfigError::InvalidBudgetSetting {
                detail: "daily_token_budget requires per_call_max_output_tokens".to_owned(),
            });
        }
        if !budget.is_enabled() && budget.per_call_max_output_tokens.is_some() {
            return Err(ConfigError::InvalidBudgetSetting {
                detail: "per_call_max_output_tokens requires daily_token_budget".to_owned(),
            });
        }
        if !budget.is_enabled() && budget.per_turn_max_tokens.is_some() {
            return Err(ConfigError::InvalidBudgetSetting {
                detail: "per_turn_max_tokens requires daily_token_budget".to_owned(),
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

        let parsed: SolenConfig = serde_json::from_str(
            r#"{"budget":{"daily_token_budget":1000,"per_call_max_output_tokens":128}}"#,
        )
        .expect("budget config");
        assert!(parsed.budget.is_enabled());
        assert_eq!(parsed.budget.ledger_retention_days, 30);
        assert!(
            parsed
                .validate_with_policy(PortPolicy::RequireExplicitPort)
                .is_ok()
        );

        let mut zero_daily = parsed.clone();
        zero_daily.budget.daily_token_budget = Some(0);
        assert!(matches!(
            zero_daily.validate_with_policy(PortPolicy::RequireExplicitPort),
            Err(ConfigError::InvalidBudgetSetting { .. })
        ));

        let mut zero_call = parsed.clone();
        zero_call.budget.per_call_max_output_tokens = Some(0);
        assert!(matches!(
            zero_call.validate_with_policy(PortPolicy::RequireExplicitPort),
            Err(ConfigError::InvalidBudgetSetting { .. })
        ));

        let mut zero_turn = parsed;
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

    #[test]
    fn budget_validation_requires_a_daily_limit_and_output_cap_together() {
        for (daily, call, turn, valid) in [
            (None, None, None, true),
            (None, None, Some(1), false),
            (None, Some(1), None, false),
            (None, Some(1), Some(1), false),
            (Some(1), None, None, false),
            (Some(1), None, Some(1), false),
            (Some(1), Some(1), None, true),
            (Some(1), Some(1), Some(1), true),
        ] {
            let config = SolenConfig {
                budget: BudgetConfig {
                    daily_token_budget: daily,
                    per_call_max_output_tokens: call,
                    per_turn_max_tokens: turn,
                    ledger_retention_days: 1,
                },
                ..SolenConfig::default()
            };
            let result = config.validate_with_policy(PortPolicy::RequireExplicitPort);
            if valid {
                assert_eq!(result, Ok(()), "{:?}", config.budget);
            } else {
                assert!(
                    matches!(result, Err(ConfigError::InvalidBudgetSetting { .. })),
                    "{:?}",
                    config.budget
                );
            }
        }
    }
}

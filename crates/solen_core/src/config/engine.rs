//! Engine pipeline tunables, conversation pacing overrides, and Fail-Closed validation.

use serde::{Deserialize, Serialize};

use super::{ConfigError, SolenConfig};
pub use crate::error::UserNoticeLocale;

/// Conservative hard ceiling on unsolicited group interjection probability (`20%`).
pub const MAX_GROUP_INTERJECTION_PROBABILITY: u8 = 20;
/// Conservative hard floor on unsolicited group interjection cooldown (`30s`).
pub const MIN_GROUP_INTERJECTION_COOLDOWN_SECS: u32 = 30;
/// Maximum allowed group burst debounce window (`5000ms`).
pub const MAX_GROUP_DEBOUNCE_MS: u64 = 5_000;
/// Maximum messages coalesced in a single group burst debounce window (`32`).
pub const MAX_GROUP_DEBOUNCE_MESSAGES: usize = 32;
/// Maximum allowed post-mention group follow-up window (`300s`).
pub const MAX_GROUP_FOLLOWUP_WINDOW_SECS: u32 = 300;

const fn default_rate_limit_burst() -> u32 {
    10
}

const fn default_rate_limit_refill_per_sec() -> u32 {
    1
}

/// Per-conversation pacing override serialized inside `conversations.pacing_json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConversationPacingOverride {
    /// Optional burst debounce window override in milliseconds (`0..=5000`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub debounce_ms: Option<u64>,
    /// Optional burst coalesce cap (`1..=32`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub debounce_max_messages: Option<usize>,
    /// Optional switch enabling unsolicited ambient group interjections (ignored for `official:`/muted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interjection_enabled: Option<bool>,
    /// Optional interjection probability (`0..=20`, conservative ceiling).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interjection_probability: Option<u8>,
    /// Optional interjection cooldown in seconds (`>= 30`, conservative floor).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interjection_cooldown_secs: Option<u32>,
}

impl ConversationPacingOverride {
    /// Parses and validates a JSON string from `conversations.pacing_json` (Fail-Closed).
    ///
    /// # Errors
    /// Returns [`ConfigError::InvalidEngineSetting`] on malformed JSON, unknown fields, or out-of-range values.
    pub fn parse_json(raw: &str) -> Result<Self, ConfigError> {
        let parsed: Self =
            serde_json::from_str(raw).map_err(|err| ConfigError::InvalidEngineSetting {
                detail: format!("invalid conversation pacing_json: {err}"),
            })?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Validates all override fields against conservative pacing bounds.
    ///
    /// # Errors
    /// Returns [`ConfigError::InvalidEngineSetting`] when any bound is exceeded.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if let Some(ms) = self.debounce_ms
            && ms > MAX_GROUP_DEBOUNCE_MS
        {
            return Err(ConfigError::InvalidEngineSetting {
                detail: format!("pacing.debounce_ms must be <= {MAX_GROUP_DEBOUNCE_MS}"),
            });
        }
        if let Some(max_msgs) = self.debounce_max_messages
            && (max_msgs == 0 || max_msgs > MAX_GROUP_DEBOUNCE_MESSAGES)
        {
            return Err(ConfigError::InvalidEngineSetting {
                detail: format!(
                    "pacing.debounce_max_messages must be in 1..={MAX_GROUP_DEBOUNCE_MESSAGES}"
                ),
            });
        }
        if let Some(prob) = self.interjection_probability
            && prob > MAX_GROUP_INTERJECTION_PROBABILITY
        {
            return Err(ConfigError::InvalidEngineSetting {
                detail: format!(
                    "pacing.interjection_probability must be <= {MAX_GROUP_INTERJECTION_PROBABILITY}"
                ),
            });
        }
        if let Some(cooldown) = self.interjection_cooldown_secs
            && cooldown < MIN_GROUP_INTERJECTION_COOLDOWN_SECS
        {
            return Err(ConfigError::InvalidEngineSetting {
                detail: format!(
                    "pacing.interjection_cooldown_secs must be >= {MIN_GROUP_INTERJECTION_COOLDOWN_SECS}"
                ),
            });
        }
        Ok(())
    }
}

/// Pure engine pipeline tunables under `[engine]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EngineSettings {
    /// Default system persona prompt prepended to conversations.
    pub system_prompt: String,
    /// Global maximum concurrent active LLM turns (`Semaphore` permits).
    pub max_inflight_turns: usize,
    /// Per-conversation bounded actor mailbox capacity.
    pub mailbox_capacity: usize,
    /// Idle seconds before an inactive conversation actor is evicted.
    pub actor_idle_evict_secs: i64,
    /// Token budget ceiling for assembled prompt context.
    pub context_token_budget: usize,
    /// Maximum recent raw messages included in the sliding window.
    pub recent_window_messages: usize,
    /// Unsummarized message threshold that triggers async `fast` model summary compaction.
    pub summary_trigger_messages: usize,
    /// Maximum concurrent background rolling-summary compaction tasks (`1..=8`, default `2`).
    pub summary_max_concurrency: usize,
    /// Maximum FTS5 memory facts injected per turn.
    pub memory_recall_limit: usize,
    /// Graceful shutdown drain timeout in seconds.
    pub shutdown_grace_secs: u64,
    /// Maximum `ReAct` tool execution rounds per turn (default `6`, hard ceiling `12`).
    pub max_tool_rounds: u8,
    /// Whole-turn wall-clock budget in seconds across LLM + tool rounds (default `60`).
    pub turn_budget_secs: u64,
    /// Maximum concurrent read-only tool calls executed in a single round (default `4`).
    pub max_read_tool_concurrency: usize,
    /// Group chat burst debounce coalescing window in milliseconds (default `400`, `0` disables).
    pub group_debounce_ms: u64,
    /// Maximum messages coalesced per burst window to prevent starvation (default `8`, `1..=32`).
    pub group_debounce_max_messages: usize,
    /// Whether unsolicited group interjections without `@Bot` are enabled (default `false`).
    pub group_interjection_enabled: bool,
    /// Conservative probability (`0..=20%`) of unsolicited group interjection when enabled.
    pub group_interjection_probability: u8,
    /// Conservative cooldown floor (`>= 30s`) between unsolicited group interjections.
    pub group_interjection_cooldown_secs: u32,
    /// Retention TTL in seconds for `inbound_dedup` rows before periodic cleanup (default `86400`).
    pub inbound_dedup_ttl_secs: i64,
    /// Periodic cleanup cadence in seconds for pruning expired `inbound_dedup` rows (default `300`).
    pub inbound_dedup_prune_interval_secs: u64,
    /// Per-principal token-bucket burst capacity for inbound rate limiting (default `10`, `>= 1`).
    #[serde(default = "default_rate_limit_burst")]
    pub rate_limit_burst: u32,
    /// Per-principal token-bucket refill rate in tokens per second (default `1`, `>= 1`).
    #[serde(default = "default_rate_limit_refill_per_sec")]
    pub rate_limit_refill_per_sec: u32,
    /// Locale for safe fallback error notices on external chat channels (default `"en"`).
    pub user_notice_locale: UserNoticeLocale,
    /// Whether external chat error notices append `[trace: tr-xxxxxx]` (default `true`).
    pub include_error_trace_id: bool,
    /// Post-mention follow-up window in seconds for private unmuted QQ groups (`0..=300`, `0` disables).
    pub group_followup_window_secs: u32,
    /// Whether suppressed ambient private QQ group text messages are persisted to history (default `false`).
    pub record_suppressed_group_messages: bool,
}

impl Default for EngineSettings {
    fn default() -> Self {
        Self {
            system_prompt: "You are Solen, a concise and helpful assistant.".to_owned(),
            max_inflight_turns: 8,
            mailbox_capacity: 32,
            actor_idle_evict_secs: 900,
            context_token_budget: 6_000,
            recent_window_messages: 20,
            summary_trigger_messages: 24,
            summary_max_concurrency: 2,
            memory_recall_limit: 5,
            shutdown_grace_secs: 10,
            max_tool_rounds: 6,
            turn_budget_secs: 60,
            max_read_tool_concurrency: 4,
            group_debounce_ms: 400,
            group_debounce_max_messages: 8,
            group_interjection_enabled: false,
            group_interjection_probability: 20,
            group_interjection_cooldown_secs: 30,
            inbound_dedup_ttl_secs: 86_400,
            inbound_dedup_prune_interval_secs: 300,
            rate_limit_burst: default_rate_limit_burst(),
            rate_limit_refill_per_sec: default_rate_limit_refill_per_sec(),
            user_notice_locale: UserNoticeLocale::En,
            include_error_trace_id: true,
            group_followup_window_secs: 0,
            record_suppressed_group_messages: false,
        }
    }
}

impl SolenConfig {
    pub(super) fn validate_engine(&self) -> Result<(), ConfigError> {
        if self.engine.max_inflight_turns == 0 {
            return Err(ConfigError::InvalidEngineSetting {
                detail: "max_inflight_turns must be >= 1".to_owned(),
            });
        }
        if self.engine.mailbox_capacity == 0 {
            return Err(ConfigError::InvalidEngineSetting {
                detail: "mailbox_capacity must be >= 1".to_owned(),
            });
        }
        if self.engine.context_token_budget < 256 {
            return Err(ConfigError::InvalidEngineSetting {
                detail: "context_token_budget must be >= 256".to_owned(),
            });
        }
        if self.engine.max_tool_rounds == 0 || self.engine.max_tool_rounds > 12 {
            return Err(ConfigError::InvalidEngineSetting {
                detail: "max_tool_rounds must be in 1..=12".to_owned(),
            });
        }
        if self.engine.turn_budget_secs == 0 {
            return Err(ConfigError::InvalidEngineSetting {
                detail: "turn_budget_secs must be >= 1".to_owned(),
            });
        }
        if self.engine.actor_idle_evict_secs < 0 {
            return Err(ConfigError::InvalidEngineSetting {
                detail: "actor_idle_evict_secs must be >= 0".to_owned(),
            });
        }
        if self.engine.max_read_tool_concurrency == 0 || self.engine.max_read_tool_concurrency > 16
        {
            return Err(ConfigError::InvalidEngineSetting {
                detail: "max_read_tool_concurrency must be in 1..=16".to_owned(),
            });
        }
        if self.engine.summary_max_concurrency == 0 || self.engine.summary_max_concurrency > 8 {
            return Err(ConfigError::InvalidEngineSetting {
                detail: "summary_max_concurrency must be in 1..=8".to_owned(),
            });
        }
        if self.engine.group_debounce_ms > MAX_GROUP_DEBOUNCE_MS {
            return Err(ConfigError::InvalidEngineSetting {
                detail: format!("group_debounce_ms must be <= {MAX_GROUP_DEBOUNCE_MS}"),
            });
        }
        if self.engine.group_debounce_max_messages == 0
            || self.engine.group_debounce_max_messages > MAX_GROUP_DEBOUNCE_MESSAGES
        {
            return Err(ConfigError::InvalidEngineSetting {
                detail: format!(
                    "group_debounce_max_messages must be in 1..={MAX_GROUP_DEBOUNCE_MESSAGES}"
                ),
            });
        }
        if self.engine.group_interjection_probability > MAX_GROUP_INTERJECTION_PROBABILITY {
            return Err(ConfigError::InvalidEngineSetting {
                detail: format!(
                    "group_interjection_probability must be <= {MAX_GROUP_INTERJECTION_PROBABILITY}"
                ),
            });
        }
        if self.engine.group_interjection_cooldown_secs < MIN_GROUP_INTERJECTION_COOLDOWN_SECS {
            return Err(ConfigError::InvalidEngineSetting {
                detail: format!(
                    "group_interjection_cooldown_secs must be >= {MIN_GROUP_INTERJECTION_COOLDOWN_SECS}"
                ),
            });
        }
        if self.engine.inbound_dedup_ttl_secs < 60 {
            return Err(ConfigError::InvalidEngineSetting {
                detail: "inbound_dedup_ttl_secs must be >= 60".to_owned(),
            });
        }
        if self.engine.inbound_dedup_prune_interval_secs == 0 {
            return Err(ConfigError::InvalidEngineSetting {
                detail: "inbound_dedup_prune_interval_secs must be >= 1".to_owned(),
            });
        }
        if self.engine.rate_limit_burst == 0 {
            return Err(ConfigError::InvalidEngineSetting {
                detail: "rate_limit_burst must be >= 1".to_owned(),
            });
        }
        if self.engine.rate_limit_refill_per_sec == 0 {
            return Err(ConfigError::InvalidEngineSetting {
                detail: "rate_limit_refill_per_sec must be >= 1".to_owned(),
            });
        }
        if self.engine.group_followup_window_secs > MAX_GROUP_FOLLOWUP_WINDOW_SECS {
            return Err(ConfigError::InvalidEngineSetting {
                detail: format!(
                    "group_followup_window_secs must be <= {MAX_GROUP_FOLLOWUP_WINDOW_SECS}"
                ),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::EngineSettings;
    use crate::config::{ConfigError, PortPolicy, SolenConfig};

    #[test]
    fn idle_eviction_accepts_zero_and_default_but_rejects_negative_seconds() {
        let mut config = SolenConfig::default();
        let policy = PortPolicy::RequireExplicitPort;
        assert_eq!(config.engine.actor_idle_evict_secs, 900);
        assert!(config.validate_with_policy(policy).is_ok());
        config.engine.actor_idle_evict_secs = 0;
        assert!(config.validate_with_policy(policy).is_ok());
        config.engine.actor_idle_evict_secs = -1;
        assert!(matches!(
            config.validate_with_policy(policy),
            Err(ConfigError::InvalidEngineSetting { detail })
                if detail == "actor_idle_evict_secs must be >= 0"
        ));
    }

    #[test]
    fn rate_limit_defaults_deserialize_and_fail_closed_on_zero() {
        let defaults = EngineSettings::default();
        assert_eq!(defaults.rate_limit_burst, 10);
        assert_eq!(defaults.rate_limit_refill_per_sec, 1);

        let parsed: EngineSettings = serde_json::from_str("{}").expect("default engine settings");
        assert_eq!(parsed.rate_limit_burst, 10);
        assert_eq!(parsed.rate_limit_refill_per_sec, 1);

        // Legacy partial sections that omit the new fields inherit the safe defaults.
        let partial: SolenConfig =
            serde_json::from_str(r#"{"engine":{"max_tool_rounds":3}}"#).expect("partial config");
        assert_eq!(partial.engine.rate_limit_burst, 10);
        assert_eq!(partial.engine.rate_limit_refill_per_sec, 1);
        assert!(
            partial
                .validate_with_policy(PortPolicy::RequireExplicitPort)
                .is_ok()
        );

        let mut zero_burst = SolenConfig::default();
        zero_burst.engine.rate_limit_burst = 0;
        assert!(matches!(
            zero_burst.validate_with_policy(PortPolicy::RequireExplicitPort),
            Err(ConfigError::InvalidEngineSetting { .. })
        ));

        let mut zero_refill = SolenConfig::default();
        zero_refill.engine.rate_limit_refill_per_sec = 0;
        assert!(matches!(
            zero_refill.validate_with_policy(PortPolicy::RequireExplicitPort),
            Err(ConfigError::InvalidEngineSetting { .. })
        ));
    }

    #[test]
    fn user_notice_locale_and_trace_flag_default_and_parse_strictly() {
        let defaults = EngineSettings::default();
        assert_eq!(defaults.user_notice_locale, super::UserNoticeLocale::En);
        assert!(defaults.include_error_trace_id);

        let zh: EngineSettings =
            serde_json::from_str(r#"{"user_notice_locale":"zh","include_error_trace_id":false}"#)
                .expect("zh settings");
        assert_eq!(zh.user_notice_locale, super::UserNoticeLocale::Zh);
        assert!(!zh.include_error_trace_id);

        assert!(serde_json::from_str::<EngineSettings>(r#"{"user_notice_locale":"fr"}"#).is_err());
    }

    #[test]
    fn followup_window_and_suppressed_recording_validate_strictly() {
        let defaults = EngineSettings::default();
        assert_eq!(defaults.group_followup_window_secs, 0);
        assert!(!defaults.record_suppressed_group_messages);

        let mut cfg = SolenConfig::default();
        cfg.engine.group_followup_window_secs = 300;
        cfg.engine.record_suppressed_group_messages = true;
        assert!(
            cfg.validate_with_policy(PortPolicy::RequireExplicitPort)
                .is_ok()
        );

        cfg.engine.group_followup_window_secs = 301;
        assert!(matches!(
            cfg.validate_with_policy(PortPolicy::RequireExplicitPort),
            Err(ConfigError::InvalidEngineSetting { .. })
        ));
        assert!(serde_json::from_str::<EngineSettings>(r#"{"unknown_followup_key":1}"#).is_err());
    }
}

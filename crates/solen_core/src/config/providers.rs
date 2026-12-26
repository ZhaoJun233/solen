//! LLM provider endpoint and logical model route configuration DTOs and validation.

use serde::{Deserialize, Serialize};

use super::{ConfigError, SolenConfig, is_valid_secret_ref, parse_env_var_ref};

/// Supported upstream LLM protocol families declared in static configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderProtocol {
    /// `OpenAI` Chat Completions compatible HTTP+SSE protocol.
    #[serde(
        rename = "openai_compatible",
        alias = "open_ai_compatible",
        alias = "openai"
    )]
    OpenAiCompatible,
    /// Anthropic Messages HTTP+SSE protocol.
    Anthropic,
    /// Google Gemini `streamGenerateContent` HTTP+SSE protocol.
    Gemini,
}

impl ProviderProtocol {
    /// Returns the canonical machine-readable wire protocol name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenAiCompatible => "openai_compatible",
            Self::Anthropic => "anthropic",
            Self::Gemini => "gemini",
        }
    }

    /// Parses a wire protocol identifier string.
    #[must_use]
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "openai" | "openai_compatible" => Some(Self::OpenAiCompatible),
            "anthropic" => Some(Self::Anthropic),
            "gemini" => Some(Self::Gemini),
            _ => None,
        }
    }
}

/// Static declaration of a single upstream LLM provider endpoint in `config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderEndpointConfig {
    /// Stable provider identifier (for example `openai-primary`).
    pub id: String,
    /// Wire protocol family.
    pub kind: ProviderProtocol,
    /// Base API URL (for example `https://api.openai.com/v1`).
    pub base_url: String,
    /// Default upstream model identifier for this provider.
    pub default_model: String,
    /// Dual-track secret reference (`${ENV_VAR}` or secret name in encrypted `secrets` table).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_ref: Option<String>,
    /// Lower priority value is tried first when no explicit alias route overrides order.
    #[serde(default = "default_provider_priority")]
    pub priority: u16,
    /// Whether this provider accepts bounded multimodal image inputs.
    #[serde(default)]
    pub supports_vision: bool,
    /// Consecutive transient failures before tripping the circuit breaker.
    #[serde(default = "default_breaker_threshold")]
    pub breaker_failure_threshold: u32,
    /// Cooldown seconds while the circuit breaker stays open.
    #[serde(default = "default_breaker_cooldown_secs")]
    pub breaker_cooldown_secs: i64,
    /// Per-request read/connect timeout in milliseconds.
    #[serde(default = "default_provider_timeout_ms")]
    pub timeout_ms: u64,
}

const fn default_provider_priority() -> u16 {
    10
}

const fn default_breaker_threshold() -> u32 {
    3
}

const fn default_breaker_cooldown_secs() -> i64 {
    30
}

const fn default_provider_timeout_ms() -> u64 {
    30_000
}

/// Single candidate `(provider_id, optional model)` in a logical model alias chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelRouteCandidate {
    /// Target [`ProviderEndpointConfig::id`].
    pub provider_id: String,
    /// Optional model override (falls back to provider `default_model` when omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

impl SolenConfig {
    pub(super) fn validate_providers(&self) -> Result<(), ConfigError> {
        let mut seen_ids = std::collections::BTreeSet::new();
        for provider in &self.providers {
            let id = provider.id.trim();
            if id.is_empty() {
                return Err(ConfigError::InvalidProvider {
                    detail: "provider id must not be empty".to_owned(),
                });
            }
            if !seen_ids.insert(id) {
                return Err(ConfigError::InvalidProvider {
                    detail: format!("duplicate provider id '{id}'"),
                });
            }
            if provider
                .api_key_ref
                .as_deref()
                .is_some_and(|r| !is_valid_secret_ref(r) && parse_env_var_ref(r.trim()).is_none())
            {
                return Err(ConfigError::InvalidProvider {
                    detail: "invalid provider api_key_ref".to_owned(),
                });
            }
            let base = provider.base_url.trim();
            if !(base.starts_with("http://") || base.starts_with("https://")) {
                return Err(ConfigError::InvalidProvider {
                    detail: format!("provider '{id}' base_url must start with http:// or https://"),
                });
            }
            if provider.default_model.trim().is_empty() {
                return Err(ConfigError::InvalidProvider {
                    detail: format!("provider '{id}' default_model must not be empty"),
                });
            }
        }
        for (alias, chain) in &self.models {
            if alias.trim().is_empty() || chain.is_empty() {
                return Err(ConfigError::InvalidProvider {
                    detail: format!("model alias '{alias}' must be non-empty with >= 1 candidate"),
                });
            }
            for candidate in chain {
                if !seen_ids.contains(candidate.provider_id.as_str()) {
                    return Err(ConfigError::InvalidProvider {
                        detail: format!(
                            "model alias '{alias}' references unknown provider '{}'",
                            candidate.provider_id
                        ),
                    });
                }
            }
        }
        Ok(())
    }
}

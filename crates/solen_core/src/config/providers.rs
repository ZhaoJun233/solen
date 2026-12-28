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
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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

impl std::fmt::Debug for ProviderEndpointConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderEndpointConfig")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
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

mod gemini;
pub use gemini::gemini_endpoint_model;

/// Checks shared provider URL policy without DNS or transport access.
///
/// # Errors
/// Rejects invalid authorities and fragments without exposing the request target.
pub fn validate_provider_base_url(raw: &str) -> Result<(), ConfigError> {
    let detail = if raw.contains('#') {
        "provider base_url must not contain a fragment"
    } else if !valid_base_url(raw) {
        "provider base_url requires HTTP(S), a valid host and optional port"
    } else {
        return Ok(());
    };
    Err(ConfigError::InvalidProvider {
        detail: detail.to_owned(),
    })
}

// Keep parsing in L0 without pulling in a transport or resolving hosts.
fn valid_base_url(raw: &str) -> bool {
    let Some(rest) = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
    else {
        return false;
    };
    if raw.contains(|c: char| c.is_whitespace() || c.is_control() || c == '\\') {
        return false;
    }
    // RFC 3986: query data may itself contain '/' and '?'. Fragments never reach HTTP.
    let target = rest.split_once('?').map_or(rest, |(target, _)| target);
    let authority = target.split('/').next().unwrap_or_default();
    let port = if let Some(ip) = authority.strip_prefix('[') {
        let Some((host, suffix)) = ip.split_once(']') else {
            return false;
        };
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        if suffix.is_empty() {
            return true;
        }
        let Some(port) = suffix.strip_prefix(':') else {
            return false;
        };
        port
    } else {
        let (host, port) = authority
            .split_once(':')
            .map_or((authority, None), |(h, p)| (h, Some(p)));
        let name = host.strip_suffix('.').unwrap_or(host);
        if name.len() > 253
            || !name.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .chars()
                        .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
            })
        {
            return false;
        }
        // Special URLs ending in a number enter the WHATWG IPv4 parser, even for
        // mixed DNS labels. Only canonical dotted decimal is allowed by policy.
        let last = name.rsplit('.').next().unwrap_or_default();
        let numeric = last.bytes().all(|b| b.is_ascii_digit())
            || last
                .strip_prefix("0x")
                .or_else(|| last.strip_prefix("0X"))
                .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()));
        if numeric && name.parse::<std::net::Ipv4Addr>().is_err() {
            return false;
        }
        let Some(port) = port else { return true };
        port
    };
    port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok_and(|value| value != 0)
}

impl ModelRouteCandidate {
    /// Resolves only against the named endpoint. An explicit blank never means default.
    #[must_use]
    pub fn resolve_model<'a>(&'a self, endpoint: &'a ProviderEndpointConfig) -> Option<&'a str> {
        let model = self.model.as_deref().unwrap_or(&endpoint.default_model);
        (self.provider_id == endpoint.id && !model.trim().is_empty()).then_some(model)
    }
}

impl SolenConfig {
    pub(super) fn validate_providers(&self) -> Result<(), ConfigError> {
        Self::validate_provider_routes(&self.providers, &self.models)
    }

    /// Checks provider configuration before constructing a router from standalone tables.
    ///
    /// # Errors
    /// Returns `InvalidProvider` when the tables cannot form valid routes.
    pub fn validate_provider_routes(
        providers: &[ProviderEndpointConfig],
        models: &std::collections::BTreeMap<String, Vec<ModelRouteCandidate>>,
    ) -> Result<(), ConfigError> {
        let mut endpoints = std::collections::BTreeMap::new();
        for provider in providers {
            let id = provider.id.as_str();
            if id.is_empty() || id != id.trim() {
                return Err(ConfigError::InvalidProvider {
                    detail: "provider id must be non-empty without surrounding whitespace"
                        .to_owned(),
                });
            }
            if endpoints.contains_key(id) {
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
            let locked = if provider.kind == ProviderProtocol::Gemini {
                gemini_endpoint_model(&provider.base_url)?
            } else {
                validate_provider_base_url(&provider.base_url)?;
                None
            };
            if locked.is_some_and(|model| model != provider.default_model) {
                return Err(gemini::model_mismatch());
            }
            endpoints.insert(id, (provider, locked));
            if provider.default_model.trim().is_empty() {
                return Err(ConfigError::InvalidProvider {
                    detail: format!("provider '{id}' default_model must not be empty"),
                });
            }
        }
        for (alias, chain) in models {
            if alias.trim().is_empty() || chain.is_empty() {
                return Err(ConfigError::InvalidProvider {
                    detail: format!("model alias '{alias}' must be non-empty with >= 1 candidate"),
                });
            }
            for candidate in chain {
                let Some(&(endpoint, locked)) = endpoints.get(candidate.provider_id.as_str())
                else {
                    return Err(ConfigError::InvalidProvider {
                        detail: format!(
                            "model alias '{alias}' references unknown provider '{}'",
                            candidate.provider_id
                        ),
                    });
                };
                let Some(model) = candidate.resolve_model(endpoint) else {
                    return Err(ConfigError::InvalidProvider {
                        detail: format!("model alias '{alias}' candidate model must not be blank"),
                    });
                };
                if locked.is_some_and(|lock| lock != model) {
                    return Err(gemini::model_mismatch());
                }
            }
        }
        Ok(())
    }
}

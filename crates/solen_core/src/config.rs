//! Pure configuration DTOs, environment overrides, and Fail-Closed validation.
//!
//! Layer 0 purity: performs zero filesystem, environment, or TOML parsing IO directly;
//! Layer 1 (`solen_storage`) parses TOML/files/env and passes validated values here, while
//! Layer 3 (`solen_server`) maps [`LoggingSettings`] into concrete logging backends.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::DATABASE_FILENAME;

/// Default loopback bind address (Fail-Closed).
pub const DEFAULT_BIND_HOST: &str = "127.0.0.1";
/// Default HTTP port for `solend`.
pub const DEFAULT_PORT: u16 = 18_245;
/// Default runtime data directory.
pub const DEFAULT_DATA_DIR: &str = "./data";

/// Policy controlling whether port `0` (ephemeral OS-assigned port) is allowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortPolicy {
    /// Production policy: port must be in `1..=65535`.
    RequireExplicitPort,
    /// Test policy: port `0` is accepted for ephemeral local listeners.
    AllowEphemeral,
}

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
    /// Maximum FTS5 memory facts injected per turn.
    pub memory_recall_limit: usize,
    /// Graceful shutdown drain timeout in seconds.
    pub shutdown_grace_secs: u64,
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
            summary_trigger_messages: 16,
            memory_recall_limit: 5,
            shutdown_grace_secs: 10,
        }
    }
}

/// Top-level Solen static configuration loaded from `config.toml` and `SOLEN_*` overrides.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SolenConfig {
    /// HTTP control-plane listener settings.
    pub server: ServerConfig,
    /// Local storage paths.
    pub storage: StorageConfig,
    /// Structured logging settings (framework-agnostic DTO).
    pub logging: LoggingSettings,
    /// Configured upstream LLM providers.
    pub providers: Vec<ProviderEndpointConfig>,
    /// Logical model aliases (for example `default`, `fast`, `vision`) to ordered candidate chains.
    pub models: BTreeMap<String, Vec<ModelRouteCandidate>>,
    /// Core dialogue engine bounds and context budgets.
    pub engine: EngineSettings,
}

/// HTTP server bind settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    /// Bind IP address (defaults to loopback `127.0.0.1`; IPv4 and IPv6 supported).
    pub bind_host: String,
    /// TCP listen port.
    pub port: u16,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_host: DEFAULT_BIND_HOST.to_owned(),
            port: DEFAULT_PORT,
        }
    }
}

impl ServerConfig {
    /// Resolves `(bind_host, port)` into a canonical [`SocketAddr`] for both IPv4 and IPv6.
    ///
    /// # Errors
    /// Returns [`ConfigError::InvalidBindHost`] if `bind_host` is not a valid IP address.
    pub fn socket_addr(&self) -> Result<SocketAddr, ConfigError> {
        let ip = self.bind_host.parse::<IpAddr>().map_err(|_parse_err| {
            ConfigError::InvalidBindHost {
                host: self.bind_host.clone(),
            }
        })?;
        Ok(SocketAddr::new(ip, self.port))
    }
}

/// Local storage configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StorageConfig {
    /// Runtime root directory holding `solen.db` and controlled state files.
    pub data_dir: PathBuf,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from(DEFAULT_DATA_DIR),
        }
    }
}

impl StorageConfig {
    /// Resolves the canonical active `SQLite` database path (`<data_dir>/solen.db`).
    #[must_use]
    pub fn database_path(&self) -> PathBuf {
        self.data_dir.join(DATABASE_FILENAME)
    }
}

/// Framework-agnostic log verbosity filter.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    /// Disable logging completely.
    Off,
    /// Errors only.
    Error,
    /// Warnings and errors.
    Warn,
    /// Informational events and above (default).
    #[default]
    Info,
    /// Debug details and above.
    Debug,
    /// Verbose trace events.
    Trace,
}

impl LogLevel {
    /// Parses a case-insensitive log level string.
    #[must_use]
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "trace" => Some(Self::Trace),
            "debug" => Some(Self::Debug),
            "info" => Some(Self::Info),
            "warn" => Some(Self::Warn),
            "error" => Some(Self::Error),
            "off" => Some(Self::Off),
            _ => None,
        }
    }

    /// Returns the canonical lowercase name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }
}

/// Output serialization format for log lines.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    /// Human-readable text lines.
    #[default]
    Text,
    /// Structured JSON lines.
    Json,
}

/// File rotation interval for file log outputs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogRotation {
    /// Single file without rotation.
    Never,
    /// Rotate hourly.
    Hourly,
    /// Rotate daily (default).
    #[default]
    Daily,
}

/// Single structured logging sink declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum LogOutputConfig {
    /// Console stdout sink.
    Console {
        /// Line format.
        #[serde(default)]
        format: LogFormat,
    },
    /// Rotating file sink.
    File {
        /// Destination file path.
        path: PathBuf,
        /// Line format.
        #[serde(default)]
        format: LogFormat,
        /// Rotation cadence.
        #[serde(default)]
        rotation: LogRotation,
        /// Optional maximum retained rotated files.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        retention: Option<NonZeroU32>,
    },
}

/// Framework-agnostic `[logging]` configuration section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingSettings {
    /// Global default level filter.
    pub level: LogLevel,
    /// Optional per-target level overrides (`crate::module` -> level).
    pub targets: BTreeMap<String, LogLevel>,
    /// Active log output sinks (must contain at least one entry).
    pub outputs: Vec<LogOutputConfig>,
}

impl Default for LoggingSettings {
    fn default() -> Self {
        Self {
            level: LogLevel::default(),
            targets: BTreeMap::new(),
            outputs: vec![LogOutputConfig::Console {
                format: LogFormat::default(),
            }],
        }
    }
}

impl LoggingSettings {
    /// Validates logging invariants without touching the filesystem.
    ///
    /// # Errors
    /// Returns [`ConfigError`] when `outputs` is empty, a file path is empty, or a target key is blank.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.outputs.is_empty() {
            return Err(ConfigError::EmptyLogOutputs);
        }
        for output in &self.outputs {
            match output {
                LogOutputConfig::Console { .. } => {}
                LogOutputConfig::File { path, .. } => {
                    if path.as_os_str().is_empty() {
                        return Err(ConfigError::EmptyLogFilePath);
                    }
                }
            }
        }
        if self.targets.keys().any(|key| key.trim().is_empty()) {
            return Err(ConfigError::EmptyLogTarget);
        }
        Ok(())
    }
}

/// Environment overrides captured from `SOLEN_*` variables by Layer 1/3 callers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnvOverrides {
    /// Optional `SOLEN_BIND_HOST` override.
    pub bind_host: Option<String>,
    /// Optional `SOLEN_PORT` override (raw string, validated on apply).
    pub port: Option<String>,
    /// Optional `SOLEN_DATA_DIR` override.
    pub data_dir: Option<String>,
    /// Optional `SOLEN_LOG_LEVEL` override.
    pub log_level: Option<String>,
}

/// Pure validation errors produced when applying overrides or validating [`SolenConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConfigError {
    /// Invalid environment variable value.
    #[error("invalid environment variable '{name}': {detail}")]
    InvalidEnv {
        /// Environment variable name.
        name: &'static str,
        /// Safe validation reason without leaking sensitive values.
        detail: String,
    },
    /// Invalid bind host IP address.
    #[error("invalid server.bind_host '{host}': must be a valid IPv4 or IPv6 address")]
    InvalidBindHost {
        /// Rejected host string.
        host: String,
    },
    /// Invalid server port.
    #[error("server.port must be non-zero in production mode")]
    ZeroPortNotAllowed,
    /// Empty `storage.data_dir`.
    #[error("storage.data_dir must not be empty")]
    EmptyDataDir,
    /// Empty `logging.outputs`.
    #[error("logging.outputs must configure at least one sink")]
    EmptyLogOutputs,
    /// File output configured with empty path.
    #[error("logging file output path must not be empty")]
    EmptyLogFilePath,
    /// Blank target key in `logging.targets`.
    #[error("logging.targets must not contain an empty target key")]
    EmptyLogTarget,
    /// Provider configuration contained an invalid or duplicate identifier, URL, or model.
    #[error("invalid provider configuration: {detail}")]
    InvalidProvider {
        /// Safe validation reason.
        detail: String,
    },
    /// Engine tunables contained an out-of-range value.
    #[error("invalid engine configuration: {detail}")]
    InvalidEngineSetting {
        /// Safe validation reason.
        detail: String,
    },
}

impl SolenConfig {
    /// Applies explicit `SOLEN_*` overrides over file defaults.
    ///
    /// # Errors
    /// Returns [`ConfigError::InvalidEnv`] when an override cannot be parsed.
    pub fn apply_env(&mut self, env: &EnvOverrides) -> Result<(), ConfigError> {
        if let Some(host) = &env.bind_host {
            let trimmed = host.trim();
            if trimmed.is_empty() {
                return Err(ConfigError::InvalidEnv {
                    name: "SOLEN_BIND_HOST",
                    detail: "must not be empty".to_owned(),
                });
            }
            trimmed.clone_into(&mut self.server.bind_host);
        }
        if let Some(port_raw) = &env.port {
            let parsed =
                port_raw
                    .trim()
                    .parse::<u16>()
                    .map_err(|parse_err| ConfigError::InvalidEnv {
                        name: "SOLEN_PORT",
                        detail: format!("must be an integer in 0..=65535 ({parse_err})"),
                    })?;
            self.server.port = parsed;
        }
        if let Some(data_dir) = &env.data_dir {
            let trimmed = data_dir.trim();
            if trimmed.is_empty() {
                return Err(ConfigError::InvalidEnv {
                    name: "SOLEN_DATA_DIR",
                    detail: "must not be empty".to_owned(),
                });
            }
            self.storage.data_dir = PathBuf::from(trimmed);
        }
        if let Some(level_raw) = &env.log_level {
            let level = LogLevel::parse_str(level_raw).ok_or_else(|| ConfigError::InvalidEnv {
                name: "SOLEN_LOG_LEVEL",
                detail: "expected one of trace, debug, info, warn, error, off".to_owned(),
            })?;
            self.logging.level = level;
        }
        Ok(())
    }

    /// Validates all configuration invariants under the selected [`PortPolicy`].
    ///
    /// # Errors
    /// Returns [`ConfigError`] when any invariant fails.
    pub fn validate_with_policy(&self, port_policy: PortPolicy) -> Result<(), ConfigError> {
        let _addr = self.server.socket_addr()?;
        if port_policy == PortPolicy::RequireExplicitPort && self.server.port == 0 {
            return Err(ConfigError::ZeroPortNotAllowed);
        }
        if self.storage.data_dir.as_os_str().is_empty() {
            return Err(ConfigError::EmptyDataDir);
        }
        self.logging.validate()?;
        self.validate_providers_and_engine()?;
        Ok(())
    }

    fn validate_providers_and_engine(&self) -> Result<(), ConfigError> {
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
        Ok(())
    }

    /// Applies [`EnvOverrides`] and validates all invariants in one call.
    ///
    /// # Errors
    /// Returns [`ConfigError`] on override or validation failure.
    pub fn finalize(
        mut self,
        env: &EnvOverrides,
        port_policy: PortPolicy,
    ) -> Result<Self, ConfigError> {
        self.apply_env(env)?;
        self.validate_with_policy(port_policy)?;
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ConfigError, EnvOverrides, LogLevel, LogOutputConfig, LoggingSettings, PortPolicy,
        ServerConfig, SolenConfig,
    };
    use std::path::PathBuf;

    #[test]
    fn default_config_is_valid_and_loopback() {
        let cfg = SolenConfig::default();
        assert_eq!(cfg.server.bind_host, "127.0.0.1");
        assert_eq!(cfg.server.port, 18_245);
        assert_eq!(
            cfg.server
                .socket_addr()
                .expect("ipv4 socket addr")
                .to_string(),
            "127.0.0.1:18245"
        );
        assert_eq!(
            cfg.storage.database_path(),
            PathBuf::from("./data/solen.db")
        );
        assert!(
            cfg.validate_with_policy(PortPolicy::RequireExplicitPort)
                .is_ok()
        );
    }

    #[test]
    fn socket_addr_handles_ipv6_canonically() {
        let server = ServerConfig {
            bind_host: "::1".to_owned(),
            port: 19_456,
        };
        let addr = server.socket_addr().expect("ipv6 socket addr");
        assert!(addr.is_ipv6());
        assert_eq!(addr.to_string(), "[::1]:19456");
    }

    #[test]
    fn env_overrides_and_validation() {
        let env = EnvOverrides {
            bind_host: Some("::1".to_owned()),
            port: Some("19000".to_owned()),
            data_dir: Some("/tmp/solen-test".to_owned()),
            log_level: Some("debug".to_owned()),
        };
        let loaded = SolenConfig::default()
            .finalize(&env, PortPolicy::RequireExplicitPort)
            .expect("valid config");
        assert_eq!(loaded.server.bind_host, "::1");
        assert_eq!(loaded.server.port, 19_000);
        assert_eq!(
            loaded.server.socket_addr().expect("ipv6 addr").to_string(),
            "[::1]:19000"
        );
        assert_eq!(loaded.logging.level, LogLevel::Debug);

        let bad_env = EnvOverrides {
            port: Some("not-a-port".to_owned()),
            ..EnvOverrides::default()
        };
        assert!(matches!(
            SolenConfig::default().finalize(&bad_env, PortPolicy::RequireExplicitPort),
            Err(ConfigError::InvalidEnv {
                name: "SOLEN_PORT",
                ..
            })
        ));
    }

    #[test]
    fn zero_port_and_empty_logging_fail_closed() {
        let env = EnvOverrides {
            port: Some("0".to_owned()),
            ..EnvOverrides::default()
        };
        assert_eq!(
            SolenConfig::default().finalize(&env, PortPolicy::RequireExplicitPort),
            Err(ConfigError::ZeroPortNotAllowed)
        );
        assert!(
            SolenConfig::default()
                .finalize(&env, PortPolicy::AllowEphemeral)
                .is_ok()
        );

        let empty_log = SolenConfig {
            logging: LoggingSettings {
                outputs: Vec::new(),
                ..LoggingSettings::default()
            },
            ..SolenConfig::default()
        };
        assert_eq!(
            empty_log.validate_with_policy(PortPolicy::RequireExplicitPort),
            Err(ConfigError::EmptyLogOutputs)
        );

        let empty_file = SolenConfig {
            logging: LoggingSettings {
                outputs: vec![LogOutputConfig::File {
                    path: PathBuf::new(),
                    format: super::LogFormat::Json,
                    rotation: super::LogRotation::Daily,
                    retention: None,
                }],
                ..LoggingSettings::default()
            },
            ..SolenConfig::default()
        };
        assert_eq!(
            empty_file.validate_with_policy(PortPolicy::RequireExplicitPort),
            Err(ConfigError::EmptyLogFilePath)
        );
    }
}

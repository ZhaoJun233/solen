//! Pure configuration DTOs, environment overrides, and Fail-Closed validation.
//!
//! Layer 0 purity: performs zero filesystem, environment, or TOML parsing IO directly;
//! Layer 1 (`solen_storage`) parses TOML/files/env and passes validated values here, while
//! Layer 3 (`solen_server`) maps [`LoggingSettings`] into concrete logging backends.

mod budget;
mod channels;
mod engine;
mod env_ref;
mod providers;
mod server;
mod tools;

pub use budget::*;
pub use channels::*;
pub use engine::*;
pub use env_ref::*;
pub use providers::*;
pub use server::*;
pub use tools::*;

#[cfg(test)]
use channels::validate_onebot_v11;

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use thiserror::Error;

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
    /// Unified tool host, built-in tools, reminders, and MCP server definitions.
    pub tools: ToolsConfig,
    /// IM channel adapters.
    pub channels: ChannelsConfig,
    /// Hard token budget settings under `[budget]` (RFC 0004 §3.1).
    pub budget: BudgetConfig,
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
    /// Invalid global control body ceiling.
    #[error("server.max_api_body_bytes must be in 4096..=1048576")]
    InvalidApiBodyLimit,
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
    /// Tool host, built-in tool, reminder, or MCP server configuration failed validation.
    #[error("invalid tools configuration: {detail}")]
    InvalidToolsSetting {
        /// Safe validation reason.
        detail: String,
    },
    /// IM channel adapter configuration failed Fail-Closed validation.
    #[error("invalid channels configuration: {detail}")]
    InvalidChannelSetting {
        /// Safe validation reason (never containing raw tokens).
        detail: String,
    },
    /// Hard token budget settings contained an out-of-range value or inconsistent limits.
    #[error("invalid budget configuration: {detail}")]
    InvalidBudgetSetting {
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
        if let Some(reference) = env.control_token_ref.as_ref().filter(|r| !r.is_empty()) {
            self.server.control_token_ref = Some(reference.clone());
        }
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
        if !(4096..=1_048_576).contains(&self.server.max_api_body_bytes) {
            return Err(ConfigError::InvalidApiBodyLimit);
        }
        if port_policy == PortPolicy::RequireExplicitPort && self.server.port == 0 {
            return Err(ConfigError::ZeroPortNotAllowed);
        }
        if self.storage.data_dir.as_os_str().is_empty() {
            return Err(ConfigError::EmptyDataDir);
        }
        self.logging.validate()?;
        self.validate_providers()?;
        self.validate_engine()?;
        self.validate_tools()?;
        self.validate_budget()?;
        self.validate_channels()?;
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
mod tests;

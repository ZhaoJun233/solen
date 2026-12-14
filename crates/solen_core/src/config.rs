//! Typed configuration schema, pure TOML parsing, environment overrides, and Fail-Closed validation.
//!
//! Layer 0 purity: performs zero filesystem or process-environment IO directly; callers in
//! Layer 1/3 load raw file text and [`EnvOverrides`] and pass them in.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use aster_forge_config::{ConfigCoreError, ConfigSettingProblem, ValidatableConfig};
use aster_forge_logging::{LevelFilter, LoggingConfig};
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

/// Top-level Solen runtime configuration loaded from TOML and `SOLEN_*` overrides.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SolenConfig {
    /// HTTP server listener settings.
    pub server: ServerConfig,
    /// Local storage paths.
    pub storage: StorageConfig,
    /// Structured logging settings forwarded to `aster_forge_logging`.
    pub logging: LoggingConfig,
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

/// Environment overrides captured from `SOLEN_*` variables.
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

/// Errors produced when loading or validating [`SolenConfig`].
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Failed to read configuration file from disk.
    #[error("failed to read config file '{path}': {source}")]
    ReadFile {
        /// File path that could not be read.
        path: PathBuf,
        /// Underlying IO error.
        #[source]
        source: std::io::Error,
    },
    /// Invalid TOML syntax or unknown field (Fail-Closed).
    #[error("failed to parse TOML configuration: {0}")]
    ParseToml(#[from] toml::de::Error),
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
    /// Logging configuration failed `aster_forge_logging` validation.
    #[error("invalid logging configuration: {0}")]
    InvalidLogging(#[from] aster_forge_logging::LoggingConfigError),
}

impl ValidatableConfig for SolenConfig {
    fn validate(&self) -> aster_forge_config::Result<()> {
        if self.server.bind_host.parse::<IpAddr>().is_err() {
            return Err(ConfigCoreError::InvalidSetting {
                field: "server.bind_host",
                problem: ConfigSettingProblem::Invalid,
            });
        }
        if self.server.port == 0 {
            return Err(ConfigCoreError::InvalidSetting {
                field: "server.port",
                problem: ConfigSettingProblem::Zero,
            });
        }
        if self.storage.data_dir.as_os_str().is_empty() {
            return Err(ConfigCoreError::InvalidSetting {
                field: "storage.data_dir",
                problem: ConfigSettingProblem::Empty,
            });
        }
        self.logging
            .validate()
            .map_err(|source| ConfigCoreError::InvalidTypedValue {
                key: "logging".to_owned(),
                source: Box::new(source),
            })?;
        Ok(())
    }
}

impl SolenConfig {
    /// Parses a TOML configuration document using `deny_unknown_fields`.
    ///
    /// # Errors
    /// Returns [`ConfigError::ParseToml`] on syntax errors or unknown keys.
    pub fn from_toml_str(raw: &str) -> Result<Self, ConfigError> {
        Ok(toml::from_str(raw)?)
    }

    /// Parses optional raw TOML content (or defaults when `None`), applies `SOLEN_*` overrides,
    /// and validates all invariants without touching the filesystem.
    ///
    /// # Errors
    /// Returns [`ConfigError`] on parse, override, or validation failure.
    pub fn load_from_str(
        raw_toml: Option<&str>,
        env: &EnvOverrides,
        port_policy: PortPolicy,
    ) -> Result<Self, ConfigError> {
        let mut config = match raw_toml {
            Some(raw) => Self::from_toml_str(raw)?,
            None => Self::default(),
        };
        config.apply_env(env)?;
        config.validate_with_policy(port_policy)?;
        Ok(config)
    }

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
            let level =
                parse_log_level(level_raw.trim()).ok_or_else(|| ConfigError::InvalidEnv {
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
        Ok(())
    }
}

fn parse_log_level(raw: &str) -> Option<LevelFilter> {
    match raw.to_ascii_lowercase().as_str() {
        "trace" => Some(LevelFilter::Trace),
        "debug" => Some(LevelFilter::Debug),
        "info" => Some(LevelFilter::Info),
        "warn" => Some(LevelFilter::Warn),
        "error" => Some(LevelFilter::Error),
        "off" => Some(LevelFilter::Off),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{ConfigError, EnvOverrides, PortPolicy, ServerConfig, SolenConfig};
    use aster_forge_config::ValidatableConfig;
    use aster_forge_logging::LevelFilter;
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
        assert!(cfg.validate().is_ok());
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
    fn rejects_unknown_fields_fail_closed() {
        let err = SolenConfig::from_toml_str("[server]\nunknown_flag = true\n");
        assert!(matches!(err, Err(ConfigError::ParseToml(_))));
    }

    #[test]
    fn env_overrides_and_validation() {
        let env = EnvOverrides {
            bind_host: Some("::1".to_owned()),
            port: Some("19000".to_owned()),
            data_dir: Some("/tmp/solen-test".to_owned()),
            log_level: Some("debug".to_owned()),
        };
        let cfg = SolenConfig::load_from_str(None, &env, PortPolicy::RequireExplicitPort);
        assert!(cfg.is_ok());
        if let Ok(loaded) = cfg {
            assert_eq!(loaded.server.bind_host, "::1");
            assert_eq!(loaded.server.port, 19_000);
            assert_eq!(
                loaded.server.socket_addr().expect("ipv6 addr").to_string(),
                "[::1]:19000"
            );
            assert_eq!(loaded.logging.level, LevelFilter::Debug);
        }

        let bad_env = EnvOverrides {
            port: Some("not-a-port".to_owned()),
            ..EnvOverrides::default()
        };
        assert!(matches!(
            SolenConfig::load_from_str(None, &bad_env, PortPolicy::RequireExplicitPort),
            Err(ConfigError::InvalidEnv {
                name: "SOLEN_PORT",
                ..
            })
        ));
    }

    #[test]
    fn zero_port_depends_on_policy() {
        let env = EnvOverrides {
            port: Some("0".to_owned()),
            ..EnvOverrides::default()
        };
        assert!(matches!(
            SolenConfig::load_from_str(None, &env, PortPolicy::RequireExplicitPort),
            Err(ConfigError::ZeroPortNotAllowed)
        ));
        assert!(SolenConfig::load_from_str(None, &env, PortPolicy::AllowEphemeral).is_ok());
    }
}

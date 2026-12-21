//! Server bind, storage path, logging, and environment override DTOs plus validation helpers.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::ConfigError;
use crate::DATABASE_FILENAME;
use crate::redaction::mask_secret_presence;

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

/// Minimum strength of an operator credential in bytes.
pub const MIN_CONTROL_TOKEN_BYTES: usize = 16;
/// Upper bound checked before hashing untrusted input.
pub const MAX_CONTROL_TOKEN_BYTES: usize = 1024;
/// Default control API request ceiling.
pub const DEFAULT_MAX_API_BODY_BYTES: usize = 65_536;

/// Only accept tokens that can round-trip through a visible ASCII bearer header.
#[must_use]
pub fn valid_control_token(token: &str) -> bool {
    (MIN_CONTROL_TOKEN_BYTES..=MAX_CONTROL_TOKEN_BYTES).contains(&token.len())
        && token.bytes().all(|b| b.is_ascii_graphic())
}

/// HTTP server bind and control settings.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    /// Bind IP address (defaults to loopback `127.0.0.1`; IPv4 and IPv6 supported).
    pub bind_host: String,
    /// TCP listen port.
    pub port: u16,
    /// Optional environment reference or encrypted database key.
    pub control_token_ref: Option<String>,
    /// Global ceiling before stricter per-operation limits.
    pub max_api_body_bytes: usize,
    /// Require the control credential for Prometheus scrapes.
    pub metrics_require_auth: bool,
}

impl std::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerConfig")
            .field("bind_host", &self.bind_host)
            .field("port", &self.port)
            .field(
                "control_token_ref",
                &mask_secret_presence(self.control_token_ref.as_deref()),
            )
            .field("max_api_body_bytes", &self.max_api_body_bytes)
            .field("metrics_require_auth", &self.metrics_require_auth)
            .finish()
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_host: DEFAULT_BIND_HOST.to_owned(),
            port: DEFAULT_PORT,
            control_token_ref: None,
            max_api_body_bytes: DEFAULT_MAX_API_BODY_BYTES,
            metrics_require_auth: true,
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
#[derive(Clone, Default, PartialEq, Eq)]
pub struct EnvOverrides {
    /// Nonempty `SOLEN_CONTROL_TOKEN_REF` takes precedence over the file.
    pub control_token_ref: Option<String>,
    /// Startup-only `SOLEN_CONTROL_TOKEN`, never copied into serializable settings.
    pub control_token: Option<String>,
    /// Optional `SOLEN_BIND_HOST` override.
    pub bind_host: Option<String>,
    /// Optional `SOLEN_PORT` override (raw string, validated on apply).
    pub port: Option<String>,
    /// Optional `SOLEN_DATA_DIR` override.
    pub data_dir: Option<String>,
    /// Optional `SOLEN_LOG_LEVEL` override.
    pub log_level: Option<String>,
}

impl std::fmt::Debug for EnvOverrides {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvOverrides")
            .field(
                "control_token_ref",
                &mask_secret_presence(self.control_token_ref.as_deref()),
            )
            .field(
                "control_token",
                &mask_secret_presence(self.control_token.as_deref()),
            )
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::ServerConfig;

    #[test]
    fn metrics_auth_is_enabled_by_default() {
        assert!(ServerConfig::default().metrics_require_auth);
    }
}

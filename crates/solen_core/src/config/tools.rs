//! Tool host, built-in tool, reminder, and MCP server configuration DTOs and validation.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{ConfigError, SolenConfig, is_valid_secret_ref};
use crate::ports::{DEFAULT_TOOL_TIMEOUT_MS, MAX_TOOL_OUTPUT_BYTES, MAX_TOOL_TIMEOUT_MS, ToolName};

/// Built-in `websearch` tool settings under `[tools.builtin.websearch]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WebSearchToolConfig {
    /// Whether the built-in `websearch` tool is registered.
    pub enabled: bool,
    /// Search JSON API endpoint URL (`http://` or `https://`; required when enabled to query).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// Optional dual-track API key reference (`${ENV_VAR}` or encrypted `secrets` name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_ref: Option<String>,
    /// Maximum results requested per search call (`1..=20`).
    pub max_results: usize,
    /// Optional per-call timeout override in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

impl Default for WebSearchToolConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            endpoint: None,
            api_key_ref: None,
            max_results: 5,
            timeout_ms: None,
        }
    }
}

/// Built-in `fetch_doc` tool settings under `[tools.builtin.fetch_doc]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FetchDocToolConfig {
    /// Whether the built-in `fetch_doc` tool is registered.
    pub enabled: bool,
    /// Maximum raw HTTP response bytes read before stripping/truncating (default `512 KiB`).
    pub max_response_bytes: usize,
    /// Optional per-call timeout override in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

impl Default for FetchDocToolConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_response_bytes: 512 * 1024,
            timeout_ms: None,
        }
    }
}

/// Built-in `memory_write` tool settings under `[tools.builtin.memory_write]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MemoryWriteToolConfig {
    /// Whether the built-in `memory_write` tool is registered.
    pub enabled: bool,
    /// Maximum fact content length in UTF-8 bytes (default `2048`).
    pub max_fact_bytes: usize,
}

impl Default for MemoryWriteToolConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_fact_bytes: 2_048,
        }
    }
}

/// Grouping of built-in Rust tool switches under `[tools.builtin]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BuiltinToolsConfig {
    /// `websearch` (`read_only = true`) configuration.
    pub websearch: WebSearchToolConfig,
    /// `fetch_doc` (`read_only = true`) configuration.
    pub fetch_doc: FetchDocToolConfig,
    /// `memory_write` (`read_only = false`) configuration.
    pub memory_write: MemoryWriteToolConfig,
}

/// Settings for the optional `reminders` feature (`reminder` tool + `ReminderDispatcher`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RemindersConfig {
    /// Whether reminders and the background dispatcher are enabled.
    pub enabled: bool,
    /// Dispatcher polling interval in seconds (`>= 1`).
    pub poll_interval_secs: u64,
    /// Minimum allowed interval between recurring cron firings in seconds (anti-DoS, `>= 60`, default `300`).
    pub min_cron_interval_secs: u64,
    /// Maximum active reminders permitted per conversation (`>= 1`, default `32`).
    pub max_jobs_per_conversation: usize,
}

impl Default for RemindersConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            poll_interval_secs: 15,
            min_cron_interval_secs: 300,
            max_jobs_per_conversation: 32,
        }
    }
}

/// Transport definition for an external MCP server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum McpTransportConfig {
    /// Streamable HTTP MCP transport (SSRF-guarded, write-only Bearer auth).
    StreamableHttp {
        /// MCP HTTP endpoint URL (`http://` or `https://`).
        url: String,
        /// Optional dual-track Bearer token reference (`${ENV_VAR}` or encrypted `secrets` name).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bearer_token_ref: Option<String>,
        /// Optional per-request timeout in milliseconds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
    },
    /// Local stdio MCP child process (isolated environment, process-tree containment).
    Stdio {
        /// Executable path or command name (executed directly without a shell).
        command: String,
        /// Exact argument vector passed to the executable.
        #[serde(default)]
        args: Vec<String>,
        /// Explicit plain environment variables injected after `env_clear()`.
        #[serde(default)]
        env_allowlist: BTreeMap<String, String>,
        /// Explicit secret environment variables resolved via `SecretStore` (`ENV_KEY -> secret_ref`).
        #[serde(default)]
        env_secret_refs: BTreeMap<String, String>,
        /// Optional per-call timeout in milliseconds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
        /// Maximum stdout JSON-RPC frame size in bytes (default `512 KiB`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_frame_bytes: Option<usize>,
    },
}

/// External MCP server configuration under `[[tools.mcp_servers]]` (Fail-Closed by default).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServerConfig {
    /// Unique MCP server identifier (`1..=64` ASCII `[A-Za-z0-9_.-]`).
    pub id: String,
    /// Whether this MCP server is enabled.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Transport configuration (`streamable_http` or `stdio`).
    pub transport: McpTransportConfig,
    /// Explicitly allowed tool names exported by this server (**default empty = Fail-Closed deny all**).
    #[serde(default)]
    pub allowed_tools: Vec<ToolName>,
    /// Subset of `allowed_tools` explicitly classified as read-only (unlisted tools default to `Mutating`).
    #[serde(default)]
    pub read_only_tools: Vec<ToolName>,
}

const fn default_true() -> bool {
    true
}

/// Unified `[tools]` configuration governing built-in Rust tools, reminders, and MCP servers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ToolsConfig {
    /// Default per-tool timeout in milliseconds (`15_000`).
    pub default_timeout_ms: u64,
    /// Hard per-tool timeout ceiling in milliseconds (`60_000`).
    pub max_timeout_ms: u64,
    /// Hard UTF-8 byte ceiling for any single tool output (`24 KiB`).
    pub max_output_bytes: usize,
    /// Built-in Rust tool switches and endpoints.
    pub builtin: BuiltinToolsConfig,
    /// Optional reminder tool and background dispatcher settings.
    pub reminders: RemindersConfig,
    /// External MCP servers (zero configured by default, Fail-Closed).
    pub mcp_servers: Vec<McpServerConfig>,
}

impl Default for ToolsConfig {
    fn default() -> Self {
        Self {
            default_timeout_ms: DEFAULT_TOOL_TIMEOUT_MS,
            max_timeout_ms: MAX_TOOL_TIMEOUT_MS,
            max_output_bytes: MAX_TOOL_OUTPUT_BYTES,
            builtin: BuiltinToolsConfig::default(),
            reminders: RemindersConfig::default(),
            mcp_servers: Vec::new(),
        }
    }
}

fn validate_tool_secret_ref(reference: &str) -> Result<(), ConfigError> {
    if !is_valid_secret_ref(reference.trim()) {
        return Err(ConfigError::InvalidToolsSetting {
            detail: "invalid tool credential reference".to_owned(),
        });
    }
    Ok(())
}

impl SolenConfig {
    pub(super) fn validate_tools(&self) -> Result<(), ConfigError> {
        let tools = &self.tools;
        if tools.max_timeout_ms == 0 || tools.max_timeout_ms > MAX_TOOL_TIMEOUT_MS {
            return Err(ConfigError::InvalidToolsSetting {
                detail: format!("max_timeout_ms must be in 1..={MAX_TOOL_TIMEOUT_MS}"),
            });
        }
        if tools.default_timeout_ms == 0 || tools.default_timeout_ms > tools.max_timeout_ms {
            return Err(ConfigError::InvalidToolsSetting {
                detail: "default_timeout_ms must be in 1..=max_timeout_ms".to_owned(),
            });
        }
        if tools.max_output_bytes == 0 || tools.max_output_bytes > MAX_TOOL_OUTPUT_BYTES {
            return Err(ConfigError::InvalidToolsSetting {
                detail: format!("max_output_bytes must be in 1..={MAX_TOOL_OUTPUT_BYTES}"),
            });
        }
        if tools.builtin.websearch.max_results == 0 || tools.builtin.websearch.max_results > 20 {
            return Err(ConfigError::InvalidToolsSetting {
                detail: "builtin.websearch.max_results must be in 1..=20".to_owned(),
            });
        }
        if let Some(reference) = &tools.builtin.websearch.api_key_ref {
            validate_tool_secret_ref(reference)?;
        }
        if let Some(endpoint) = &tools.builtin.websearch.endpoint {
            let trimmed = endpoint.trim();
            if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
                return Err(ConfigError::InvalidToolsSetting {
                    detail: "builtin.websearch.endpoint must start with http:// or https://"
                        .to_owned(),
                });
            }
        }
        if tools.builtin.fetch_doc.max_response_bytes == 0 {
            return Err(ConfigError::InvalidToolsSetting {
                detail: "builtin.fetch_doc.max_response_bytes must be >= 1".to_owned(),
            });
        }
        if tools.builtin.memory_write.max_fact_bytes == 0 {
            return Err(ConfigError::InvalidToolsSetting {
                detail: "builtin.memory_write.max_fact_bytes must be >= 1".to_owned(),
            });
        }
        if tools.reminders.poll_interval_secs == 0 {
            return Err(ConfigError::InvalidToolsSetting {
                detail: "reminders.poll_interval_secs must be >= 1".to_owned(),
            });
        }
        if tools.reminders.min_cron_interval_secs < 60 {
            return Err(ConfigError::InvalidToolsSetting {
                detail: "reminders.min_cron_interval_secs must be >= 60".to_owned(),
            });
        }
        if tools.reminders.max_jobs_per_conversation == 0 {
            return Err(ConfigError::InvalidToolsSetting {
                detail: "reminders.max_jobs_per_conversation must be >= 1".to_owned(),
            });
        }
        self.validate_mcp_servers()
    }

    pub(super) fn validate_mcp_servers(&self) -> Result<(), ConfigError> {
        let mut seen_ids = std::collections::BTreeSet::new();
        for server in &self.tools.mcp_servers {
            let id = server.id.trim();
            if ToolName::parse(id).is_err() {
                return Err(ConfigError::InvalidToolsSetting {
                    detail: format!("invalid mcp server id '{id}'"),
                });
            }
            if !seen_ids.insert(id) {
                return Err(ConfigError::InvalidToolsSetting {
                    detail: format!("duplicate mcp server id '{id}'"),
                });
            }
            match &server.transport {
                McpTransportConfig::StreamableHttp {
                    url,
                    bearer_token_ref,
                    ..
                } => {
                    if let Some(reference) = bearer_token_ref {
                        validate_tool_secret_ref(reference)?;
                    }
                    let trimmed = url.trim();
                    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
                        return Err(ConfigError::InvalidToolsSetting {
                            detail: format!(
                                "mcp server '{id}' url must start with http:// or https://"
                            ),
                        });
                    }
                }
                McpTransportConfig::Stdio {
                    command,
                    env_secret_refs,
                    max_frame_bytes,
                    ..
                } => {
                    for reference in env_secret_refs.values() {
                        validate_tool_secret_ref(reference)?;
                    }
                    if command.trim().is_empty() {
                        return Err(ConfigError::InvalidToolsSetting {
                            detail: format!("mcp server '{id}' stdio command must not be empty"),
                        });
                    }
                    if max_frame_bytes.is_some_and(|n| n < 1024) {
                        return Err(ConfigError::InvalidToolsSetting {
                            detail: format!(
                                "mcp server '{id}' stdio max_frame_bytes must be >= 1024"
                            ),
                        });
                    }
                }
            }
        }
        Ok(())
    }
}

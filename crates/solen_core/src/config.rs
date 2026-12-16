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
use crate::content::MAX_INLINE_IMAGE_BYTES;
use crate::net_policy::{EndpointSchemeKind, validate_static_endpoint_url};
use crate::ports::{DEFAULT_TOOL_TIMEOUT_MS, MAX_TOOL_OUTPUT_BYTES, MAX_TOOL_TIMEOUT_MS, ToolName};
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

/// Conservative hard ceiling on unsolicited group interjection probability (`20%`).
pub const MAX_GROUP_INTERJECTION_PROBABILITY: u8 = 20;
/// Conservative hard floor on unsolicited group interjection cooldown (`30s`).
pub const MIN_GROUP_INTERJECTION_COOLDOWN_SECS: u32 = 30;
/// Maximum allowed group burst debounce window (`5000ms`).
pub const MAX_GROUP_DEBOUNCE_MS: u64 = 5_000;
/// Maximum messages coalesced in a single group burst debounce window (`32`).
pub const MAX_GROUP_DEBOUNCE_MESSAGES: usize = 32;
/// Maximum allowed `WebSocket` / HTTP channel frame size (`16 MiB`).
pub const MAX_CHANNEL_FRAME_BYTES: usize = 16 * 1024 * 1024;
/// Default `OneBot` v11 reverse `WebSocket` mount path.
pub const DEFAULT_ONEBOT_REVERSE_WS_PATH: &str = "/channels/onebot/ws";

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
        }
    }
}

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

/// Transport connection mode for the `OneBot` v11 channel adapter.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OneBotConnectionMode {
    /// Active outbound client `WebSocket` connection to `NapCat` / `OneBot`.
    #[default]
    ForwardWs,
    /// Passive reverse `WebSocket` server mounted on `solen_control`.
    ReverseWs,
    /// Outbound HTTP API only (no `WebSocket` event loop).
    HttpOnly,
}

/// Static configuration for the `OneBot` v11 (`NapCat`) channel under `[channels.onebot_v11]`.
///
/// Custom `Debug` redacts `access_token_ref` so secrets or reference names never leak into logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OneBotV11Config {
    /// Whether the `OneBot` v11 adapter is active.
    pub enabled: bool,
    /// Transport mode (`forward_ws`, `reverse_ws`, or `http_only`).
    pub mode: OneBotConnectionMode,
    /// Forward `WebSocket` endpoint (`ws://` or `wss://`), required when `mode == forward_ws`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_url: Option<String>,
    /// Route path mounted on `solen_control` when `mode == reverse_ws` (default `"/channels/onebot/ws"`).
    pub reverse_ws_path: String,
    /// Optional `OneBot` v11 HTTP API base URL (`http://` or `https://`) for `send_*_msg` and `get_msg`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_api_url: Option<String>,
    /// Dual-track secret reference (`${ENV_VAR}` or `secrets` table key) for Bearer/`access_token` auth.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token_ref: Option<String>,
    /// Optional expected bot `self_id` used to drop self-echo messages before first heartbeat.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_id: Option<String>,
    /// Initial reconnect backoff in milliseconds (`>= 50`, default `1000`).
    pub reconnect_initial_ms: u64,
    /// Maximum reconnect backoff ceiling in milliseconds (`>= reconnect_initial_ms`, default `30000`).
    pub reconnect_max_ms: u64,
    /// Maximum silence/heartbeat interval in seconds before marking the adapter not ready (`>= 5`, default `60`).
    pub heartbeat_timeout_secs: u64,
    /// Hard maximum inbound `WebSocket` frame byte ceiling to prevent OOM (default `1 MiB`).
    pub max_ws_frame_bytes: usize,
    /// Hard maximum HTTP API response body byte ceiling (default `1 MiB`).
    pub max_http_response_bytes: usize,
    /// Per-call HTTP API timeout in milliseconds (`>= 500`, default `10000`).
    pub http_timeout_ms: u64,
    /// Maximum characters per outbound platform message chunk (default `2000`).
    pub max_outbound_chars: usize,
    /// Hard byte limit for on-demand in-memory image fetches (`1..=5 MiB`, default `5 MiB`).
    pub max_image_bytes: usize,
    /// Whether to resolve quoted `reply` segments via `get_msg` when configured (default `true`).
    pub fetch_quote_context: bool,
}

impl Default for OneBotV11Config {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: OneBotConnectionMode::ForwardWs,
            ws_url: None,
            reverse_ws_path: DEFAULT_ONEBOT_REVERSE_WS_PATH.to_owned(),
            http_api_url: None,
            access_token_ref: None,
            self_id: None,
            reconnect_initial_ms: 1_000,
            reconnect_max_ms: 30_000,
            heartbeat_timeout_secs: 60,
            max_ws_frame_bytes: 1024 * 1024,
            max_http_response_bytes: 1024 * 1024,
            http_timeout_ms: 10_000,
            max_outbound_chars: 2_000,
            max_image_bytes: MAX_INLINE_IMAGE_BYTES,
            fetch_quote_context: true,
        }
    }
}

impl std::fmt::Debug for OneBotV11Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OneBotV11Config")
            .field("enabled", &self.enabled)
            .field("mode", &self.mode)
            .field("ws_url", &self.ws_url)
            .field("reverse_ws_path", &self.reverse_ws_path)
            .field("http_api_url", &self.http_api_url)
            .field(
                "access_token_ref",
                &mask_secret_presence(self.access_token_ref.as_deref()),
            )
            .field("self_id", &self.self_id)
            .field("reconnect_initial_ms", &self.reconnect_initial_ms)
            .field("reconnect_max_ms", &self.reconnect_max_ms)
            .field("heartbeat_timeout_secs", &self.heartbeat_timeout_secs)
            .field("max_ws_frame_bytes", &self.max_ws_frame_bytes)
            .field("max_http_response_bytes", &self.max_http_response_bytes)
            .field("http_timeout_ms", &self.http_timeout_ms)
            .field("max_outbound_chars", &self.max_outbound_chars)
            .field("max_image_bytes", &self.max_image_bytes)
            .field("fetch_quote_context", &self.fetch_quote_context)
            .finish()
    }
}

/// Static `FeishuConfig` webhook settings; credentials are resolved only at startup.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent switches in the public TOML schema"
)]
pub struct FeishuConfig {
    /// Enable this platform adapter.
    pub enabled: bool,
    /// Ingress transport; only `webhook` is supported.
    pub mode: String,
    /// Literal callback mount path.
    pub webhook_path: String,
    /// HTTPS API origin.
    pub api_base: String,
    /// Explicitly trust custom HTTPS origins.
    pub allow_custom_endpoints: bool,
    /// Platform application identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    /// Application secret reference.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_secret_ref: Option<String>,
    /// Event encryption key reference.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypt_key_ref: Option<String>,
    /// Challenge verification token reference.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification_token_ref: Option<String>,
    /// Optional explicit bot identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bot_open_id: Option<String>,
    /// Opt in to plaintext verification instead of encryption.
    pub allow_unencrypted_verification_token: bool,
    /// Accepted signature clock skew in seconds.
    pub replay_window_secs: u64,
    /// Whole callback deadline in milliseconds.
    pub webhook_deadline_ms: u64,
    /// URL verification deadline in milliseconds.
    pub challenge_deadline_ms: u64,
    /// Maximum inbound payload size.
    pub max_webhook_body_bytes: usize,
    /// Maximum upstream response size.
    pub max_http_response_bytes: usize,
    /// Upstream request timeout in milliseconds.
    pub http_timeout_ms: u64,
    /// Actor enrichment deadline in milliseconds.
    pub enrichment_timeout_ms: u64,
    /// Chunk character ceiling.
    pub max_outbound_chars: usize,
    /// Single image byte limit.
    pub max_image_bytes: usize,
    /// Image count limit per message.
    pub max_images_per_message: usize,
    /// Resolve same-conversation quotes.
    pub fetch_quote_context: bool,
}
impl Default for FeishuConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: "webhook".to_owned(),
            webhook_path: "/channels/feishu/webhook".to_owned(),
            api_base: "https://open.feishu.cn".to_owned(),
            allow_custom_endpoints: false,
            app_id: None,
            app_secret_ref: None,
            encrypt_key_ref: None,
            verification_token_ref: None,
            bot_open_id: None,
            allow_unencrypted_verification_token: false,
            replay_window_secs: 300,
            webhook_deadline_ms: 2_500,
            challenge_deadline_ms: 800,
            max_webhook_body_bytes: 262_144,
            max_http_response_bytes: 1_048_576,
            http_timeout_ms: 10_000,
            enrichment_timeout_ms: 3_000,
            max_outbound_chars: 3_000,
            max_image_bytes: 5_242_880,
            max_images_per_message: 4,
            fetch_quote_context: true,
        }
    }
}
impl std::fmt::Debug for FeishuConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FeishuConfig")
            .field("enabled", &self.enabled)
            .field(
                "app_secret_ref",
                &mask_secret_presence(self.app_secret_ref.as_deref()),
            )
            .field(
                "encrypt_key_ref",
                &mask_secret_presence(self.encrypt_key_ref.as_deref()),
            )
            .field(
                "verification_token_ref",
                &mask_secret_presence(self.verification_token_ref.as_deref()),
            )
            .finish_non_exhaustive()
    }
}
/// Static `QqOfficialConfig` webhook settings; credentials are resolved only at startup.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent switches in the public TOML schema"
)]
pub struct QqOfficialConfig {
    /// Enable this platform adapter.
    pub enabled: bool,
    /// Ingress transport; only `webhook` is supported.
    pub mode: String,
    /// Literal callback mount path.
    pub webhook_path: String,
    /// Legacy sandbox compatibility.
    pub sandbox: bool,
    /// HTTPS API origin.
    pub api_base: String,
    /// HTTPS token endpoint.
    pub token_url: String,
    /// Explicitly trust custom HTTPS origins.
    pub allow_custom_endpoints: bool,
    /// Platform application identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    /// Platform client secret reference.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret_ref: Option<String>,
    /// Accepted signature clock skew in seconds.
    pub replay_window_secs: u64,
    /// Whole callback deadline in milliseconds.
    pub webhook_deadline_ms: u64,
    /// Maximum passive reply lifetime in seconds.
    pub group_passive_window_secs: u64,
    /// Maximum inbound payload size.
    pub max_webhook_body_bytes: usize,
    /// Maximum upstream response size.
    pub max_http_response_bytes: usize,
    /// Upstream request timeout in milliseconds.
    pub http_timeout_ms: u64,
    /// Actor enrichment deadline in milliseconds.
    pub enrichment_timeout_ms: u64,
    /// Chunk character ceiling.
    pub max_outbound_chars: usize,
    /// Single image byte limit.
    pub max_image_bytes: usize,
    /// Image count limit per message.
    pub max_images_per_message: usize,
    /// Strip outbound links.
    pub strip_links: bool,
    /// Permit outbound Markdown.
    pub enable_markdown: bool,
}
impl Default for QqOfficialConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: "webhook".to_owned(),
            webhook_path: "/channels/qq-official/webhook".to_owned(),
            sandbox: false,
            api_base: "https://api.bot.qq.com".to_owned(),
            token_url: "https://api.bot.qq.com/app/getAppAccessToken".to_owned(),
            allow_custom_endpoints: false,
            app_id: None,
            client_secret_ref: None,
            replay_window_secs: 300,
            webhook_deadline_ms: 2_500,
            group_passive_window_secs: 3_600,
            max_webhook_body_bytes: 262_144,
            max_http_response_bytes: 1_048_576,
            http_timeout_ms: 10_000,
            enrichment_timeout_ms: 3_000,
            max_outbound_chars: 1_500,
            max_image_bytes: 5_242_880,
            max_images_per_message: 4,
            strip_links: true,
            enable_markdown: false,
        }
    }
}
impl std::fmt::Debug for QqOfficialConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QqOfficialConfig")
            .field("enabled", &self.enabled)
            .field(
                "client_secret_ref",
                &mask_secret_presence(self.client_secret_ref.as_deref()),
            )
            .finish_non_exhaustive()
    }
}
/// Top-level `[channels]` configuration grouping IM channel adapters and extension slots.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ChannelsConfig {
    /// Production `OneBot` v11 (`NapCat`) adapter settings.
    pub onebot_v11: OneBotV11Config,
    /// Feishu / Lark Open Platform webhook adapter.
    pub feishu: FeishuConfig,
    /// Reserved extension slot for QQ Official Open Platform (`official:` trust domain).
    pub qq_official: QqOfficialConfig,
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
    /// Unified tool host, built-in tools, reminders, and MCP server definitions.
    pub tools: ToolsConfig,
    /// IM channel adapters.
    pub channels: ChannelsConfig,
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
            metrics_require_auth: false,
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
        self.validate_channels()?;
        Ok(())
    }

    fn validate_providers(&self) -> Result<(), ConfigError> {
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
        Ok(())
    }

    fn validate_engine(&self) -> Result<(), ConfigError> {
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
        Ok(())
    }

    fn validate_channels(&self) -> Result<(), ConfigError> {
        validate_onebot_v11(&self.channels.onebot_v11)?;
        let ChannelsConfig {
            onebot_v11: ob,
            feishu: f,
            qq_official: q,
        } = &self.channels;
        validate_channel_mount_path(&f.webhook_path)?;
        validate_channel_mount_path(&q.webhook_path)?;
        let mut paths = std::collections::BTreeSet::new();
        for (active, path) in [
            (
                ob.enabled && ob.mode == OneBotConnectionMode::ReverseWs,
                &ob.reverse_ws_path,
            ),
            (f.enabled, &f.webhook_path),
            (q.enabled, &q.webhook_path),
        ] {
            if active && !paths.insert(path) {
                return Err(invalid_channel("duplicate channel mount"));
            }
        }
        validate_webhooks(f, q, self.engine.inbound_dedup_ttl_secs)
    }

    fn validate_tools(&self) -> Result<(), ConfigError> {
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

    fn validate_mcp_servers(&self) -> Result<(), ConfigError> {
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
                McpTransportConfig::StreamableHttp { url, .. } => {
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
                    max_frame_bytes,
                    ..
                } => {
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

fn invalid_channel(detail: &str) -> ConfigError {
    ConfigError::InvalidChannelSetting {
        detail: detail.to_owned(),
    }
}
fn valid_reference(value: &str) -> bool {
    if let Some(rest) = value.strip_prefix("${") {
        return rest.strip_suffix('}').is_some_and(|name| {
            !name.is_empty()
                && name.bytes().enumerate().all(|(i, b)| {
                    b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit())
                })
        });
    }
    !value.is_empty()
        && value.trim() == value
        && value.len() <= 128
        && !value.chars().any(char::is_control)
}
fn validate_origin(url: &str, trusted: &[&str]) -> Result<(), ConfigError> {
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(invalid_channel("HTTPS endpoint required"));
    };
    let authority = rest.split('/').next().unwrap_or_default();
    let host = authority.strip_suffix(":443").unwrap_or(authority);
    if validate_static_endpoint_url(url, EndpointSchemeKind::Http).is_err()
        || url.trim() != url
        || rest.contains(['?', '#', '\\'])
        || rest.split('/').any(|s| matches!(s, "." | ".."))
        || (!trusted.is_empty() && !trusted.iter().any(|h| host.eq_ignore_ascii_case(h)))
    {
        return Err(invalid_channel("invalid or untrusted webhook endpoint"));
    }
    Ok(())
}
/// Returns whether an API base is safe to import without custom endpoint opt-in.
#[must_use]
pub fn trusted_feishu_origin(url: &str) -> bool {
    validate_origin(url, &["open.feishu.cn", "open.larksuite.com"]).is_ok()
}

/// Only the legacy sandbox may import the sandbox hostname.
#[must_use]
pub fn trusted_qq_api_origin(url: &str, config: &QqOfficialConfig) -> bool {
    validate_origin(
        url,
        if config.sandbox {
            &[
                "api.bot.qq.com",
                "api.sgroup.qq.com",
                "sandbox.api.sgroup.qq.com",
            ]
        } else {
            &["api.bot.qq.com", "api.sgroup.qq.com"]
        },
    )
    .is_ok()
}

/// Credential exchange has a smaller trust set than message delivery.
#[must_use]
pub fn trusted_qq_token_origin(url: &str) -> bool {
    validate_origin(url, &["api.bot.qq.com", "bots.qq.com"]).is_ok()
}

fn validate_webhooks(f: &FeishuConfig, q: &QqOfficialConfig, ttl: i64) -> Result<(), ConfigError> {
    if f.mode != "webhook"
        || !(30..=600).contains(&f.replay_window_secs)
        || !(500..=2_900).contains(&f.webhook_deadline_ms)
        || !(200..=950).contains(&f.challenge_deadline_ms)
        || !(4_096..=1_048_576).contains(&f.max_webhook_body_bytes)
        || !(4_096..=16_777_216).contains(&f.max_http_response_bytes)
        || !(500..=60_000).contains(&f.http_timeout_ms)
        || !(200..=15_000).contains(&f.enrichment_timeout_ms)
        || !(100..=4_000).contains(&f.max_outbound_chars)
        || !(1..=5_242_880).contains(&f.max_image_bytes)
        || !(0..=8).contains(&f.max_images_per_message)
    {
        return Err(invalid_channel("FeishuConfig invalid mode or limit"));
    }
    if q.mode != "webhook"
        || !(30..=600).contains(&q.replay_window_secs)
        || !(500..=2_900).contains(&q.webhook_deadline_ms)
        || !(60..=3_600).contains(&q.group_passive_window_secs)
        || !(4_096..=1_048_576).contains(&q.max_webhook_body_bytes)
        || !(4_096..=16_777_216).contains(&q.max_http_response_bytes)
        || !(500..=60_000).contains(&q.http_timeout_ms)
        || !(200..=15_000).contains(&q.enrichment_timeout_ms)
        || !(100..=2_000).contains(&q.max_outbound_chars)
        || !(1..=5_242_880).contains(&q.max_image_bytes)
        || !(0..=8).contains(&q.max_images_per_message)
    {
        return Err(invalid_channel("QqOfficialConfig invalid mode or limit"));
    }

    if f.allow_custom_endpoints {
        validate_origin(&f.api_base, &[])?;
    } else if !trusted_feishu_origin(&f.api_base) {
        return Err(invalid_channel("invalid or untrusted Feishu endpoint"));
    }
    if q.allow_custom_endpoints {
        validate_origin(&q.api_base, &[])?;
        validate_origin(&q.token_url, &[])?;
    } else if !trusted_qq_api_origin(&q.api_base, q) || !trusted_qq_token_origin(&q.token_url) {
        return Err(invalid_channel("invalid or untrusted QQ endpoint"));
    }
    for value in [
        &f.app_secret_ref,
        &f.encrypt_key_ref,
        &f.verification_token_ref,
        &q.client_secret_ref,
    ]
    .into_iter()
    .flatten()
    {
        if !valid_reference(value) {
            return Err(invalid_channel("invalid webhook credential reference"));
        }
    }
    if f.allow_unencrypted_verification_token && f.encrypt_key_ref.is_some() {
        return Err(invalid_channel("plaintext and encrypted modes conflict"));
    }
    if f.enabled
        && (ttl < 28_800
            || f.app_id.as_deref().is_none_or(|v| v.trim().is_empty())
            || f.app_secret_ref.is_none()
            || if f.allow_unencrypted_verification_token {
                f.verification_token_ref.is_none()
            } else {
                f.encrypt_key_ref.is_none()
            })
    {
        return Err(invalid_channel("invalid Feishu credentials or retention"));
    }
    if q.enabled
        && (ttl < 7200
            || q.app_id.as_deref().is_none_or(|v| v.trim().is_empty())
            || q.client_secret_ref.is_none())
    {
        return Err(invalid_channel("invalid QQ credentials or retention"));
    }
    Ok(())
}
fn validate_onebot_v11(ob: &OneBotV11Config) -> Result<(), ConfigError> {
    if ob.reconnect_initial_ms < 50 || ob.reconnect_max_ms < ob.reconnect_initial_ms {
        return Err(ConfigError::InvalidChannelSetting {
            detail: "onebot_v11 reconnect_initial_ms (>= 50) must be <= reconnect_max_ms"
                .to_owned(),
        });
    }
    if ob.heartbeat_timeout_secs < 5 || ob.http_timeout_ms < 500 {
        return Err(ConfigError::InvalidChannelSetting {
            detail: "onebot_v11 heartbeat_timeout_secs >= 5 and http_timeout_ms >= 500 required"
                .to_owned(),
        });
    }
    if ob.max_ws_frame_bytes < 4_096
        || ob.max_ws_frame_bytes > MAX_CHANNEL_FRAME_BYTES
        || ob.max_http_response_bytes < 4_096
        || ob.max_http_response_bytes > MAX_CHANNEL_FRAME_BYTES
    {
        return Err(ConfigError::InvalidChannelSetting {
            detail: format!(
                "onebot_v11 frame/http bounds must be in 4096..={MAX_CHANNEL_FRAME_BYTES}"
            ),
        });
    }
    if ob.max_outbound_chars < 100
        || ob.max_outbound_chars > 10_000
        || ob.max_image_bytes == 0
        || ob.max_image_bytes > MAX_INLINE_IMAGE_BYTES
    {
        return Err(ConfigError::InvalidChannelSetting {
            detail: format!(
                "onebot_v11 max_outbound_chars (100..=10000) or max_image_bytes (1..={MAX_INLINE_IMAGE_BYTES}) out of range"
            ),
        });
    }
    if let Some(ws_url) = &ob.ws_url {
        validate_static_endpoint_url(ws_url, EndpointSchemeKind::WebSocket).map_err(|err| {
            ConfigError::InvalidChannelSetting {
                detail: format!("onebot_v11.ws_url invalid: {err}"),
            }
        })?;
    }
    if let Some(http_url) = &ob.http_api_url {
        validate_static_endpoint_url(http_url, EndpointSchemeKind::Http).map_err(|err| {
            ConfigError::InvalidChannelSetting {
                detail: format!("onebot_v11.http_api_url invalid: {err}"),
            }
        })?;
    }
    validate_channel_mount_path(&ob.reverse_ws_path)?;
    validate_onebot_enabled_requirements(ob)
}
/// Validate a literal mount disjoint from all control routes.
/// # Errors
/// Returns a static configuration error for dynamic, ambiguous or reserved paths.
pub fn validate_channel_mount_path(path: &str) -> Result<(), ConfigError> {
    if !path.starts_with('/')
        || matches!(
            path,
            "/" | "/healthz" | "/readyz" | "/metrics" | "/web/assets" | "/api" | "/api/v1"
        )
        || path.starts_with("/api/v1/")
        || path.starts_with("/web/assets/")
        || !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-._~".contains(&b))
        || path
            .split('/')
            .skip(1)
            .any(|part| matches!(part, "" | "." | ".."))
    {
        return Err(ConfigError::InvalidChannelSetting {
            detail: "channel mount path must be a non-reserved literal route".to_owned(),
        });
    }
    Ok(())
}

fn validate_onebot_enabled_requirements(ob: &OneBotV11Config) -> Result<(), ConfigError> {
    if !ob.enabled {
        return Ok(());
    }
    match ob.mode {
        OneBotConnectionMode::ForwardWs => {
            if ob
                .ws_url
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
            {
                return Err(ConfigError::InvalidChannelSetting {
                    detail: "onebot_v11.ws_url is required when enabled in forward_ws mode"
                        .to_owned(),
                });
            }
        }
        OneBotConnectionMode::ReverseWs => {
            if ob
                .access_token_ref
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
            {
                return Err(ConfigError::InvalidChannelSetting {
                    detail:
                        "onebot_v11.access_token_ref is required in reverse_ws mode (Fail-Closed)"
                            .to_owned(),
                });
            }
        }
        OneBotConnectionMode::HttpOnly => {
            if ob
                .http_api_url
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
            {
                return Err(ConfigError::InvalidChannelSetting {
                    detail: "onebot_v11.http_api_url is required when enabled in http_only mode"
                        .to_owned(),
                });
            }
        }
    }
    Ok(())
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
            ..ServerConfig::default()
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
            ..EnvOverrides::default()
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

    #[test]
    fn tools_and_mcp_config_enforce_fail_closed_defaults_and_serde_validation() {
        let cfg = SolenConfig::default();
        assert!(cfg.tools.mcp_servers.is_empty());
        assert_eq!(cfg.tools.max_output_bytes, 24 * 1024);
        assert_eq!(cfg.tools.default_timeout_ms, 15_000);
        assert_eq!(cfg.engine.max_tool_rounds, 6);
        assert_eq!(cfg.engine.turn_budget_secs, 60);
        assert_eq!(cfg.engine.max_read_tool_concurrency, 4);

        // Minimal MCP config omits allowed_tools -> must default to empty (Fail-Closed).
        let mcp_json = r#"{
            "id": "docs",
            "transport": {
                "kind": "streamable_http",
                "url": "https://mcp.example.com/rpc"
            }
        }"#;
        let parsed: super::McpServerConfig =
            serde_json::from_str(mcp_json).expect("valid mcp config");
        assert!(parsed.allowed_tools.is_empty());
        assert!(parsed.read_only_tools.is_empty());
        assert!(parsed.enabled);

        // Unknown field rejected by deny_unknown_fields.
        assert!(
            serde_json::from_str::<super::McpServerConfig>(
                r#"{"id":"docs","unknown":true,"transport":{"kind":"streamable_http","url":"https://mcp.example.com"}}"#
            )
            .is_err()
        );
        // Invalid ToolName inside allowed_tools rejected at serde boundary.
        assert!(
            serde_json::from_str::<super::McpServerConfig>(
                r#"{"id":"docs","allowed_tools":["../bad"],"transport":{"kind":"streamable_http","url":"https://mcp.example.com"}}"#
            )
            .is_err()
        );

        // Duplicate MCP server IDs and invalid engine rounds fail validation.
        let mut dup_cfg = SolenConfig::default();
        dup_cfg.tools.mcp_servers.push(parsed.clone());
        dup_cfg.tools.mcp_servers.push(parsed);
        assert!(matches!(
            dup_cfg.validate_with_policy(PortPolicy::RequireExplicitPort),
            Err(ConfigError::InvalidToolsSetting { .. })
        ));

        let mut bad_rounds = SolenConfig::default();
        bad_rounds.engine.max_tool_rounds = 13;
        assert!(matches!(
            bad_rounds.validate_with_policy(PortPolicy::RequireExplicitPort),
            Err(ConfigError::InvalidEngineSetting { .. })
        ));
    }

    #[test]
    fn control_settings_are_bounded_and_redacted() {
        let env = EnvOverrides {
            control_token_ref: Some("test-key".into()),
            control_token: Some("test-token".into()),
            ..Default::default()
        };
        let mut config = SolenConfig::default();
        config.apply_env(&env).expect("overrides");
        assert_eq!(config.server.control_token_ref.as_deref(), Some("test-key"));
        assert!(!format!("{env:?}{config:?}").contains("test-"));
        assert!(
            !serde_json::to_string(&config)
                .expect("config")
                .contains("test-token")
        );
        for size in [4095, 4096, 65536, 1_048_576, 1_048_577] {
            config.server.max_api_body_bytes = size;
            assert_eq!(
                config
                    .validate_with_policy(PortPolicy::RequireExplicitPort)
                    .is_ok(),
                (4096..=1_048_576).contains(&size)
            );
        }
        for size in [15, 16, 1024, 1025] {
            assert_eq!(
                super::valid_control_token(&"a".repeat(size)),
                (16..=1024).contains(&size)
            );
        }
        for bad in [
            " test-token-10001",
            "test-token-10001 ",
            "test-token-10\t001",
            "test-token-10\0abc",
        ] {
            assert!(!super::valid_control_token(bad));
        }
    }

    #[test]
    fn reverse_ws_route_must_be_literal_and_disjoint_from_control_routes() {
        for path in [
            "/api",
            "/api/v1",
            "/api/v1/ws",
            "/healthz",
            "/readyz",
            "/metrics",
            "/web/assets",
            "/web/assets/main.js",
            "/ws/{id}",
            "/ws/{*tail}",
            "/ws/:id",
            "/ws/*",
            "/ws/}",
            "/ws?x",
            " /ws",
            "/../metrics",
        ] {
            let ob = super::OneBotV11Config {
                reverse_ws_path: path.into(),
                ..Default::default()
            };
            assert!(super::validate_onebot_v11(&ob).is_err(), "{path}");
        }
        assert!(super::validate_onebot_v11(&super::OneBotV11Config::default()).is_ok());
    }

    #[test]
    fn onebot_config_debug_redacts_token_and_enforces_fail_closed_validation() {
        let mut cfg = SolenConfig::default();
        cfg.channels.onebot_v11.enabled = true;
        cfg.channels.onebot_v11.mode = super::OneBotConnectionMode::ReverseWs;
        cfg.channels.onebot_v11.access_token_ref = None;
        assert!(matches!(
            cfg.validate_with_policy(PortPolicy::RequireExplicitPort),
            Err(ConfigError::InvalidChannelSetting { .. })
        ));

        cfg.channels.onebot_v11.access_token_ref = Some("secret-onebot-tok-10001".to_owned());
        assert!(
            cfg.validate_with_policy(PortPolicy::RequireExplicitPort)
                .is_ok()
        );
        let dbg = format!("{:?}", cfg.channels.onebot_v11);
        assert!(dbg.contains("<configured>"));
        assert!(!dbg.contains("secret-onebot-tok-10001"));

        // Forward WS requires ws:// or wss:// and forbids embedded credentials.
        cfg.channels.onebot_v11.mode = super::OneBotConnectionMode::ForwardWs;
        cfg.channels.onebot_v11.ws_url = Some("ws://user:pass@127.0.0.1:3001".to_owned());
        assert!(matches!(
            cfg.validate_with_policy(PortPolicy::RequireExplicitPort),
            Err(ConfigError::InvalidChannelSetting { .. })
        ));
        cfg.channels.onebot_v11.ws_url = Some("ws://127.0.0.1:3001".to_owned());
        assert!(
            cfg.validate_with_policy(PortPolicy::RequireExplicitPort)
                .is_ok()
        );

        // Conversation pacing override enforces conservative bounds and deny_unknown_fields.
        let valid_pacing = super::ConversationPacingOverride::parse_json(
            r#"{"debounce_ms":250,"interjection_enabled":true,"interjection_probability":15,"interjection_cooldown_secs":45}"#,
        )
        .expect("valid pacing override");
        assert_eq!(valid_pacing.debounce_ms, Some(250));
        assert!(
            super::ConversationPacingOverride::parse_json(r#"{"interjection_probability":50}"#)
                .is_err()
        );
        assert!(
            super::ConversationPacingOverride::parse_json(r#"{"interjection_cooldown_secs":10}"#)
                .is_err()
        );
        assert!(super::ConversationPacingOverride::parse_json(r#"{"unknown":1}"#).is_err());
    }

    #[test]
    fn disabled_webhooks_are_validated_and_enabled_adapters_stay_locked() {
        let mut cfg = SolenConfig::default();
        assert!(cfg.validate_channels().is_ok());
        for path in [
            "/api",
            "/api/v1/items",
            "/web/assets/a",
            "/healthz",
            "/metrics",
            "/readyz",
            "/a/../b",
            "/a//b",
            "/x/{id}",
            "/x%20",
        ] {
            cfg.channels.feishu.webhook_path = path.into();
            assert!(cfg.validate_channels().is_err());
        }
        cfg.channels.feishu.webhook_path = "/hook-a".into();
        cfg.channels.feishu.app_secret_ref = Some("${BAD-NAME}".into());
        assert!(cfg.validate_channels().is_err());
        cfg.channels.feishu.app_secret_ref = Some("${TEST_SECRET}".into());
        cfg.channels.feishu.encrypt_key_ref = Some("test-key".into());
        cfg.channels.feishu.app_id = Some("app".into());
        cfg.channels.qq_official.app_id = Some("app".into());
        cfg.channels.qq_official.client_secret_ref = Some("test-client".into());
        let debug = format!("{:?}", cfg.channels);
        for raw in ["TEST_SECRET", "test-key", "test-client"] {
            assert!(!debug.contains(raw));
        }
        cfg.channels.qq_official.webhook_deadline_ms = 2901;
        assert!(cfg.validate_channels().is_err());
        cfg.channels.qq_official.webhook_deadline_ms = 2900;
        cfg.channels.qq_official.token_url = "https://api.bot.qq.com.example.com/token".into();
        assert!(cfg.validate_channels().is_err());
        cfg.channels.qq_official.allow_custom_endpoints = true;
        assert!(cfg.validate_channels().is_ok());
        cfg.channels.feishu.enabled = true;
        cfg.engine.inbound_dedup_ttl_secs = 28_799;
        assert!(cfg.validate_channels().is_err());
        cfg.engine.inbound_dedup_ttl_secs = 28_800;
        assert!(cfg.validate_channels().is_ok());
        cfg.channels.feishu.allow_unencrypted_verification_token = true;
        assert!(cfg.validate_channels().is_err());
        cfg.channels.feishu.encrypt_key_ref = None;
        assert!(cfg.validate_channels().is_err());
        cfg.channels.feishu.verification_token_ref = Some("token".into());
        assert!(cfg.validate_channels().is_ok());
        cfg.channels.feishu.enabled = false;
        cfg.channels.qq_official.enabled = true;
        cfg.engine.inbound_dedup_ttl_secs = 7199;
        assert!(cfg.validate_channels().is_err());
        cfg.engine.inbound_dedup_ttl_secs = 7200;
        cfg.validate_channels().expect("QQ retention floor");
        let reference = cfg.channels.qq_official.client_secret_ref.take();
        assert!(cfg.validate_channels().is_err());
        cfg.channels.qq_official.client_secret_ref = reference;
        cfg.engine.inbound_dedup_ttl_secs = 28_800;
        cfg.channels.feishu.enabled = true;
        cfg.validate_channels().expect("distinct webhook mounts");
        cfg.channels.qq_official.webhook_path = "/hook-a".into();
        assert!(
            cfg.validate_channels()
                .expect_err("conflict")
                .to_string()
                .contains("duplicate")
        );
    }
}

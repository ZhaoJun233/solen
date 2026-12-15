//! Layer 0 port traits decoupling pure Bot orchestration from concrete IO adapters.

use std::future::Future;
use std::pin::Pin;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::channel::{ChannelKind, ConversationKey};
use crate::content::ContentBlock;
use crate::error::SolenError;
use crate::policy::{PrincipalRole, ToolMutability};

/// Object-safe boxed future alias used across Layer 0 async port traits.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Health readiness probe implemented by runtime subsystems.
pub trait ReadinessProbe: Send + Sync {
    /// Stable component name reported in readiness summaries.
    fn component_name(&self) -> &'static str;
    /// Returns `true` when the component is ready to serve traffic.
    fn is_ready(&self) -> bool;
}

/// Minimal storage diagnostic port implemented by Layer 1 storage adapters.
pub trait StoragePort: Send + Sync {
    /// Returns the canonical active database path string for diagnostics.
    fn database_location(&self) -> &str;
}

/// Stored conversation metadata record (single Bot instance with per-conversation overrides).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationRecord {
    /// Canonical conversation scope key.
    pub conversation_key: ConversationKey,
    /// Owning channel kind.
    pub channel_kind: ChannelKind,
    /// Display-redacted conversation label.
    pub title_masked: String,
    /// Optional per-conversation persona override.
    pub persona_id: Option<String>,
    /// Optional per-conversation logical model override.
    pub model_override: Option<String>,
    /// Whether unsolicited/standard replies are muted for this conversation.
    pub muted: bool,
    /// Unix timestamp (seconds) of the last observed activity.
    pub last_active_unix: i64,
}

/// Persisted message record in a conversation timeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredMessage {
    /// Monotonic database row identifier (`0` before persistence).
    pub id: i64,
    /// Owning conversation scope key.
    pub conversation_key: ConversationKey,
    /// Optional platform-native message identifier.
    pub platform_msg_id: Option<String>,
    /// Platform sender identifier.
    pub sender_id: String,
    /// Sender display label.
    pub sender_name: String,
    /// Message role (`user`, `assistant`, `tool`, `system`).
    pub role: String,
    /// Serialized text or multimodal summary payload.
    pub content: String,
    /// `true` when authored by this Solen Bot instance.
    pub is_self: bool,
    /// Unix timestamp (seconds) when recorded.
    pub created_unix: i64,
}

/// Persistence port for conversations and sliding-window message history.
pub trait ConversationRepo: Send + Sync {
    /// Loads a conversation record if present.
    fn get<'a>(
        &'a self,
        key: &'a ConversationKey,
    ) -> BoxFuture<'a, Result<Option<ConversationRecord>, SolenError>>;

    /// Inserts or updates conversation metadata.
    fn upsert<'a>(
        &'a self,
        record: &'a ConversationRecord,
    ) -> BoxFuture<'a, Result<(), SolenError>>;

    /// Appends one message atomically and returns its assigned row identifier.
    fn append_message<'a>(
        &'a self,
        message: &'a StoredMessage,
    ) -> BoxFuture<'a, Result<i64, SolenError>>;

    /// Reads up to `limit` most recent messages in chronological order.
    fn recent_messages<'a>(
        &'a self,
        key: &'a ConversationKey,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<StoredMessage>, SolenError>>;
}

/// Rolling conversation summary maintained asynchronously by a fast model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationSummary {
    /// Owning conversation scope key.
    pub conversation_key: ConversationKey,
    /// Compact rolling summary text.
    pub summary_text: String,
    /// Highest message row ID incorporated into `summary_text`.
    pub covered_until_msg_id: i64,
    /// Unix timestamp (seconds) of last update.
    pub updated_unix: i64,
}

/// Explicitly written long-term memory fact scoped strictly to a single `scope_key`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryFact {
    /// Database row identifier (`0` before insert).
    pub id: i64,
    /// Strict isolation boundary (`conversation_key` or trust-domain scope).
    pub scope_key: ConversationKey,
    /// Optional subject principal identifier.
    pub subject_id: Option<String>,
    /// Fact category label (for example `preference`, `profile`, `note`).
    pub category: String,
    /// Concise fact text.
    pub content: String,
    /// Unix timestamp (seconds) of last update.
    pub updated_unix: i64,
}

/// Persistence port for rolling summaries and FTS5/BM25 long-term memory facts.
pub trait MemoryRepo: Send + Sync {
    /// Fetches the rolling summary for a conversation.
    fn get_summary<'a>(
        &'a self,
        key: &'a ConversationKey,
    ) -> BoxFuture<'a, Result<Option<ConversationSummary>, SolenError>>;

    /// Atomically replaces the rolling summary.
    fn upsert_summary<'a>(
        &'a self,
        summary: &'a ConversationSummary,
    ) -> BoxFuture<'a, Result<(), SolenError>>;

    /// Persists an explicitly requested memory fact (never silent background extraction).
    fn write_fact<'a>(&'a self, fact: &'a MemoryFact) -> BoxFuture<'a, Result<i64, SolenError>>;

    /// Searches memory facts strictly inside `scope_key` via FTS5/BM25.
    fn search_facts<'a>(
        &'a self,
        scope_key: &'a ConversationKey,
        query: &'a str,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<MemoryFact>, SolenError>>;
}

/// Outcome of attempting to register an inbound platform event key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DedupStatus {
    /// First time this event key was observed.
    Fresh,
    /// Event key was already processed within the retention window.
    Duplicate,
}

/// Idempotency deduplication port across all inbound channels.
pub trait DedupRepo: Send + Sync {
    /// Records `(channel, event_key)` atomically if unseen.
    fn record_if_new<'a>(
        &'a self,
        channel: ChannelKind,
        event_key: &'a str,
        seen_unix: i64,
    ) -> BoxFuture<'a, Result<DedupStatus, SolenError>>;

    /// Removes entries older than `cutoff_unix` and returns the deleted row count.
    fn prune_before(&self, cutoff_unix: i64) -> BoxFuture<'_, Result<u64, SolenError>>;
}

/// Runtime key/value setting override repository (`settings` table).
pub trait ConfigRepo: Send + Sync {
    /// Reads a JSON setting under `(scope_key, key)`.
    fn get_setting<'a>(
        &'a self,
        scope_key: &'a str,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<Value>, SolenError>>;

    /// Persists a JSON setting under `(scope_key, key)`.
    fn set_setting<'a>(
        &'a self,
        scope_key: &'a str,
        key: &'a str,
        value: &'a Value,
        updated_unix: i64,
    ) -> BoxFuture<'a, Result<(), SolenError>>;
}

/// Secret value wrapper that never reveals plaintext in `Debug` output.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretValue(String);

impl SecretValue {
    /// Wraps a plaintext secret value in memory.
    #[must_use]
    pub fn new(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    /// Exposes the underlying secret string for authorized transport headers only.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretValue(<redacted>)")
    }
}

/// Dual-track secret resolution port (`${ENV_VAR}` or encrypted `secrets` table).
pub trait SecretStore: Send + Sync {
    /// Resolves a secret by reference name without logging plaintext.
    fn resolve<'a>(
        &'a self,
        secret_ref: &'a str,
    ) -> BoxFuture<'a, Result<Option<SecretValue>, SolenError>>;

    /// Encrypts and stores a secret under `name`.
    fn put<'a>(
        &'a self,
        name: &'a str,
        value: &'a SecretValue,
        updated_unix: i64,
    ) -> BoxFuture<'a, Result<(), SolenError>>;

    /// Deletes a stored secret by name.
    fn delete<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<(), SolenError>>;
}

/// Validation failures when constructing or deserializing a [`ToolName`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ToolNameError {
    /// Tool name was empty or exceeded 64 ASCII characters.
    #[error("tool name must be 1..=64 ASCII characters")]
    InvalidLength,
    /// Tool name contained characters outside `[A-Za-z0-9_.-]` or leading/trailing separators.
    #[error("tool name must use only ASCII [A-Za-z0-9_.-] and start with an alphanumeric char")]
    InvalidCharacters,
}

/// Validated canonical tool identifier shared by native Rust tools and MCP servers.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct ToolName(String);

impl TryFrom<String> for ToolName {
    type Error = ToolNameError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl ToolName {
    /// Validates and constructs a [`ToolName`] (`1..=64` ASCII `[A-Za-z0-9_.-]`, alphanumeric start).
    ///
    /// # Errors
    /// Returns [`ToolNameError`] when empty, oversized, or containing disallowed characters.
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, ToolNameError> {
        let s = raw.as_ref();
        if s.is_empty() || s.len() > 64 {
            return Err(ToolNameError::InvalidLength);
        }
        let valid_first = s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric());
        let valid_all = s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
        if !valid_first || !valid_all {
            return Err(ToolNameError::InvalidCharacters);
        }
        Ok(Self(s.to_owned()))
    }

    /// Returns the validated tool name string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Tool schema descriptor shared by native Rust tools and MCP servers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolSpec {
    /// Validated namespaced ASCII tool identifier (`<= 64` chars).
    pub name: ToolName,
    /// Concise model-facing tool description (`<= 400` chars).
    pub description: String,
    /// JSON Schema describing expected arguments.
    pub input_schema: Value,
    /// Read-only vs mutating classification used by RBAC and concurrency gates.
    pub mutability: ToolMutability,
    /// Per-call timeout ceiling in milliseconds.
    pub timeout_ms: u64,
}

/// Context supplied to a tool invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCallContext {
    /// Scoped conversation key (read-only metadata).
    pub conversation_key: ConversationKey,
    /// Caller's resolved role.
    pub caller_role: PrincipalRole,
    /// Maximum response byte ceiling enforced by the host.
    pub max_output_bytes: usize,
}

/// Bounded output returned from a tool execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolOutput {
    /// UTF-8 tool response payload (truncated safely if exceeding host cap).
    pub content: String,
    /// Indicates the tool signaled a domain error inside its payload.
    pub is_error: bool,
    /// Indicates host-side truncation occurred.
    pub truncated: bool,
}

/// Single extension abstraction unifying native Rust tools and MCP servers.
pub trait ToolProvider: Send + Sync {
    /// Stable provider identifier (for example `builtin` or `mcp.docs`).
    fn provider_id(&self) -> &str;
    /// Declares all tools exported by this provider.
    fn list_tools(&self) -> &[ToolSpec];
    /// Invokes a named tool with validated JSON arguments.
    fn call<'a>(
        &'a self,
        ctx: &'a ToolCallContext,
        tool_name: &'a str,
        arguments: Value,
    ) -> BoxFuture<'a, Result<ToolOutput, SolenError>>;
}

/// Host-level registry aggregating [`ToolProvider`] backends with policy filtering.
pub trait ToolRegistryPort: Send + Sync {
    /// Lists tools visible to a caller in the given conversation scope.
    fn list_for_scope(&self, key: &ConversationKey, role: PrincipalRole) -> Vec<ToolSpec>;
    /// Dispatches a tool invocation after policy and timeout enforcement.
    fn invoke<'a>(
        &'a self,
        ctx: &'a ToolCallContext,
        tool_name: &'a str,
        arguments: Value,
    ) -> BoxFuture<'a, Result<ToolOutput, SolenError>>;
}

/// Single conversational message sent to an LLM provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmMessage {
    /// Message role (`system`, `user`, `assistant`, `tool`).
    pub role: String,
    /// Multimodal content blocks.
    pub blocks: Vec<ContentBlock>,
}

/// Model completion request dispatched across Layer 1 `solen_providers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmRequest {
    /// Logical model alias (for example `default`, `fast`, `vision`).
    pub model_alias: String,
    /// Ordered prompt messages.
    pub messages: Vec<LlmMessage>,
    /// Tool schemas visible for this turn.
    pub tools: Vec<ToolSpec>,
    /// Optional maximum output tokens.
    pub max_output_tokens: Option<u32>,
}

/// Tool call emitted by an LLM response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmToolCall {
    /// Provider-assigned call correlation ID.
    pub call_id: String,
    /// Requested tool name.
    pub tool_name: String,
    /// JSON arguments object.
    pub arguments: Value,
}

/// Token accounting reported by an LLM provider.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    /// Prompt/input tokens consumed.
    pub input_tokens: u64,
    /// Completion/output tokens generated.
    pub output_tokens: u64,
}

/// Normalized LLM completion response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmResponse {
    /// Concrete provider identifier that served the request.
    pub provider_id: String,
    /// Concrete upstream model name.
    pub model: String,
    /// Assistant textual reply (if any).
    pub text: String,
    /// Tool calls requested by the model.
    pub tool_calls: Vec<LlmToolCall>,
    /// Token usage summary.
    pub usage: TokenUsage,
}

/// Layer 1 LLM routing and streaming execution port.
pub trait LlmProviderPort: Send + Sync {
    /// Stable router or provider identifier.
    fn provider_id(&self) -> &str;
    /// Executes a completion request with failover and circuit breaking.
    fn complete<'a>(
        &'a self,
        request: &'a LlmRequest,
    ) -> BoxFuture<'a, Result<LlmResponse, SolenError>>;
}

/// Outbound message payload delivered to an IM or local channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundMessage {
    /// Target conversation scope key.
    pub conversation_key: ConversationKey,
    /// Optional platform message ID to reply to.
    pub reply_to_message_id: Option<String>,
    /// Ordered content blocks to render.
    pub blocks: Vec<ContentBlock>,
}

/// Channel outbound delivery port implemented by `solen_channels`.
pub trait ChannelOutboundPort: Send + Sync {
    /// Channel kind served by this outbound adapter.
    fn channel_kind(&self) -> ChannelKind;
    /// Sends an outbound message and returns an optional platform message identifier.
    fn send<'a>(
        &'a self,
        message: &'a OutboundMessage,
    ) -> BoxFuture<'a, Result<Option<String>, SolenError>>;
}

/// Safe runtime status snapshot exposed to `/api/v1/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeStatusSnapshot {
    /// Active conversation actor count.
    pub active_actors: usize,
    /// Registered channel count.
    pub channel_count: usize,
    /// Registered LLM provider count.
    pub provider_count: usize,
    /// Registered tool count.
    pub tool_count: usize,
}

/// Explicit mute transition enum avoiding boolean parameters (`max-fn-params-bools = 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MuteState {
    /// Conversation replies are muted.
    Muted,
    /// Conversation replies are active.
    Active,
}

/// Layer 2 engine control port consumed by `solen_control` (keeps L2 crates peer-decoupled).
pub trait BotControlPort: Send + Sync {
    /// Returns a redacted runtime status snapshot.
    fn runtime_status(&self) -> BoxFuture<'_, Result<RuntimeStatusSnapshot, SolenError>>;
    /// Toggles mute state for a conversation.
    fn set_conversation_muted<'a>(
        &'a self,
        key: &'a ConversationKey,
        state: MuteState,
    ) -> BoxFuture<'a, Result<(), SolenError>>;
    /// Clears rolling summary / active context window for a conversation.
    fn clear_conversation_context<'a>(
        &'a self,
        key: &'a ConversationKey,
    ) -> BoxFuture<'a, Result<(), SolenError>>;
}

/// Signed webhook ingress port decoupling HTTP handlers (`solen_control`) from channel adapters.
pub trait WebhookIngressPort: Send + Sync {
    /// Channel kind handled by this webhook receiver.
    fn channel_kind(&self) -> ChannelKind;
    /// Verifies and accepts a raw webhook payload, returning an HTTP response body string.
    fn handle_webhook<'a>(
        &'a self,
        signature_header: Option<&'a str>,
        timestamp_header: Option<&'a str>,
        body: &'a [u8],
    ) -> BoxFuture<'a, Result<String, SolenError>>;
}

/// Schedule specification for optional `reminder` jobs (`scheduled_jobs` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReminderSchedule {
    /// Fires once at a specific Unix timestamp (seconds).
    Once {
        /// Target Unix timestamp in seconds.
        fire_at_unix: i64,
    },
    /// Fires repeatedly according to a 5-field cron expression.
    Cron {
        /// Standard 5-field cron expression.
        expression: String,
    },
}

/// Persisted reminder job decoupled from the main conversation turn pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReminderJob {
    /// Unique job identifier.
    pub id: String,
    /// Target conversation where the reminder will be pushed via [`ChannelOutboundPort`].
    pub conversation_key: ConversationKey,
    /// Principal who created the reminder.
    pub creator_id: String,
    /// Reminder text payload.
    pub prompt: String,
    /// Schedule definition.
    pub schedule: ReminderSchedule,
    /// Next scheduled execution Unix timestamp (seconds).
    pub next_fire_unix: i64,
}

/// Persistence port for the optional `reminder` feature (`scheduled_jobs`).
pub trait ReminderStorePort: Send + Sync {
    /// Persists a newly created reminder job.
    fn create_job<'a>(&'a self, job: &'a ReminderJob) -> BoxFuture<'a, Result<(), SolenError>>;
    /// Lists jobs due at or before `now_unix`.
    fn list_due_jobs(&self, now_unix: i64) -> BoxFuture<'_, Result<Vec<ReminderJob>, SolenError>>;
    /// Marks a one-shot job completed or advances a recurring job's next fire timestamp.
    fn advance_or_complete<'a>(
        &'a self,
        job_id: &'a str,
        next_fire_unix: Option<i64>,
    ) -> BoxFuture<'a, Result<(), SolenError>>;
    /// Deletes a reminder job by ID.
    fn delete_job<'a>(&'a self, job_id: &'a str) -> BoxFuture<'a, Result<(), SolenError>>;
}

#[cfg(test)]
mod tests {
    use super::{SecretValue, ToolName, ToolNameError};

    #[test]
    fn secret_value_redacts_debug_output() {
        let secret = SecretValue::new("sk-synthetic-10001");
        assert_eq!(secret.expose(), "sk-synthetic-10001");
        let dbg = format!("{secret:?}");
        assert_eq!(dbg, "SecretValue(<redacted>)");
        assert!(!dbg.contains("10001"));
    }

    #[test]
    fn tool_name_enforces_charset_and_length_on_parse_and_deserialize() {
        let valid = ToolName::parse("mcp.docs_search-v1").expect("valid tool name");
        assert_eq!(valid.as_str(), "mcp.docs_search-v1");

        assert_eq!(ToolName::parse(""), Err(ToolNameError::InvalidLength));
        assert_eq!(
            ToolName::parse("a".repeat(65)),
            Err(ToolNameError::InvalidLength)
        );
        assert_eq!(
            ToolName::parse("../escape"),
            Err(ToolNameError::InvalidCharacters)
        );
        assert_eq!(
            ToolName::parse("bad name"),
            Err(ToolNameError::InvalidCharacters)
        );
        assert!(serde_json::from_str::<ToolName>(r#""bad\nname""#).is_err());
        assert!(serde_json::from_str::<ToolName>(r#""valid.tool""#).is_ok());
    }
}

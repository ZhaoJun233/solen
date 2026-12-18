//! Layer 0 port traits decoupling pure Bot orchestration from concrete IO adapters.

mod control;
pub use control::*;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::channel::{ChannelKind, ConversationKey};
use crate::config::ProviderProtocol;
use crate::content::ContentBlock;
use crate::error::SolenError;
use crate::policy::{ChatVisibility, DirectAllowlist, PrincipalRole, ToolGrant, ToolMutability};

/// Object-safe boxed future alias used across Layer 0 async port traits.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Health readiness probe implemented by runtime subsystems.
pub trait ReadinessProbe: Send + Sync {
    /// Stable component name reported in readiness summaries.
    fn component_name(&self) -> &'static str;
    /// Returns `true` when the component is ready to serve traffic.
    fn is_ready(&self) -> bool;
}

// Existing non-administrative adapters must never report successful changes by default.
fn unsupported_admin_operation<'a, T: 'a>() -> BoxFuture<'a, Result<T, SolenError>> {
    Box::pin(async {
        Err(SolenError::PolicyDenied {
            component: "storage",
            reason: "admin_operation_unsupported",
        })
    })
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
    /// Optional per-conversation pacing override JSON (`ConversationPacingOverride`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pacing_json: Option<String>,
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
    /// Page metadata in descending activity and ascending key order.
    fn list_conversations<'a>(
        &'a self,
        _query: &'a ConversationListQuery,
    ) -> BoxFuture<'a, Result<ConversationPage, SolenError>> {
        unsupported_admin_operation()
    }
    /// Atomically update existing metadata and return the committed row.
    fn patch_conversation<'a>(
        &'a self,
        _key: &'a ConversationKey,
        _patch: &'a ConversationPatch,
    ) -> BoxFuture<'a, Result<Option<ConversationRecord>, SolenError>> {
        unsupported_admin_operation()
    }

    /// Monotonic per-conversation policy revision advanced on every committed metadata change.
    ///
    /// `None` means the repository does not track revisions and callers must compare record
    /// contents instead.
    fn conversation_revision(
        &self,
        _key: &ConversationKey,
    ) -> BoxFuture<'_, Result<Option<u64>, SolenError>> {
        Box::pin(async { Ok(None) })
    }

    /// Zero-await revision token for last-moment policy gates paired with the async revision.
    ///
    /// Returns `None` when the repository cannot expose an atomic in-memory token. Both tool
    /// execution and external enrichment downloads strictly require sync tokens from both the
    /// access and conversation repositories: when either is missing, tools are Fail-Closed denied
    /// and external enrichment skips all quote/image downloads while retaining the plain-text
    /// inbound. Implementations must return a token that changes on every committed metadata
    /// mutation observed by this repository instance.
    fn sync_conversation_revision(&self, _key: &ConversationKey) -> Option<u64> {
        None
    }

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

    /// Updates only the mute flag without overwriting concurrently changed metadata.
    fn set_muted<'a>(
        &'a self,
        key: &'a ConversationKey,
        state: MuteState,
    ) -> BoxFuture<'a, Result<(), SolenError>>;

    /// Creates a new scope or updates only its activity timestamp, preserving control settings.
    fn touch<'a>(
        &'a self,
        key: &'a ConversationKey,
        channel: ChannelKind,
        title: String,
        now: i64,
    ) -> BoxFuture<'a, Result<(), SolenError>>;

    /// Checks the full timeline, including assistant rows, for a platform ID in this scope.
    /// Unlike event keys, committed platform IDs remain unique after the ingress TTL expires.
    fn has_platform_message<'a>(
        &'a self,
        key: &'a ConversationKey,
        platform_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, SolenError>>;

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

    /// Reads up to `limit` messages strictly newer than `after_id` in chronological order.
    fn messages_after<'a>(
        &'a self,
        key: &'a ConversationKey,
        after_id: i64,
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
    /// List the most recently updated facts in one exact scope.
    fn list_facts<'a>(
        &'a self,
        _scope_key: &'a ConversationKey,
        _limit: usize,
    ) -> BoxFuture<'a, Result<Vec<MemoryFact>, SolenError>> {
        unsupported_admin_operation()
    }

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

    /// Deletes any stored rolling summary for a conversation.
    fn delete_summary<'a>(
        &'a self,
        key: &'a ConversationKey,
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

    /// Atomic alias set operation. Legacy repositories fail closed for non-singletons.
    fn record_if_all_new<'a>(
        &'a self,
        channel: ChannelKind,
        keys: &'a [String],
        seen_unix: i64,
    ) -> BoxFuture<'a, Result<DedupStatus, SolenError>> {
        if let [key] = keys {
            return self.record_if_new(channel, key, seen_unix);
        }
        Box::pin(async {
            Err(SolenError::Internal {
                component: "dedup",
                detail: "atomic key set unsupported".to_owned(),
            })
        })
    }
    /// Atomic alias set operation. Legacy repositories fail closed for non-singletons.
    fn release_keys_if_seen<'a>(
        &'a self,
        channel: ChannelKind,
        keys: &'a [String],
        seen_unix: i64,
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        if let [key] = keys {
            return self.release_if_seen(channel, key, seen_unix);
        }
        Box::pin(async {
            Err(SolenError::Internal {
                component: "dedup",
                detail: "atomic key set unsupported".to_owned(),
            })
        })
    }
    /// Removes entries older than `cutoff_unix` and returns the deleted row count.
    fn prune_before(&self, cutoff_unix: i64) -> BoxFuture<'_, Result<u64, SolenError>>;

    /// Removes a previously recorded event after its turn was cancelled before completion.
    fn release_if_seen<'a>(
        &'a self,
        channel: ChannelKind,
        event_key: &'a str,
        seen_unix: i64,
    ) -> BoxFuture<'a, Result<(), SolenError>>;
}

/// Durable monotonic revocation watermarks keyed by canonical conversation key.
///
/// Channel adapters use this to keep revoked conversations fenced across restarts: an event whose
/// timestamp is `<=` the stored watermark can never reopen a passive trigger slot.
pub trait RevocationStore: Send + Sync {
    /// Loads all persisted `(conversation_key, revoked_until_unix)` watermarks.
    ///
    /// # Errors
    /// Returns a storage error when persisted watermarks cannot be read or decoded; callers must
    /// fail closed instead of accepting events under an unknown revocation state.
    fn load_revocations(&self) -> BoxFuture<'_, Result<Vec<(String, i64)>, SolenError>>;

    /// Atomically raises the watermark for `conversation_key`; an earlier timestamp never lowers it.
    ///
    /// # Errors
    /// Returns a storage error when the watermark cannot be durably advanced.
    fn advance_revocation<'a>(
        &'a self,
        conversation_key: &'a str,
        event_unix: i64,
    ) -> BoxFuture<'a, Result<(), SolenError>>;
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

    /// Lists stored secret names in deterministic sorted order (never exposes plaintext values).
    fn list_names(&self) -> BoxFuture<'_, Result<Vec<String>, SolenError>>;

    /// Monotonic credential commit revision advanced when a `put`/`delete` transaction commits.
    ///
    /// The revision must not advance for queued, failed, or cancelled writes that never commit.
    /// Stores with asynchronous `resolve` must expose value and revision from the same commit
    /// boundary (for example by reading both in one snapshot and updating the cached revision)
    /// so caches bracketing `resolve` with revision reads never accept stale pre-commit state.
    ///
    /// `None` means the store does not track commits; token caches then fall back to value
    /// fingerprinting, which cannot observe delete-then-restore of the same value.
    fn credential_revision(&self) -> Option<u64> {
        None
    }
}

/// Persisted access control rule binding a principal/scope to a three-tier [`PrincipalRole`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessRule {
    /// Scope key (`"*"` for global default or a specific canonical [`ConversationKey`] string).
    pub scope_key: String,
    /// Principal identifier (`"*"` for scope default or a platform sender ID).
    pub principal_id: String,
    /// Assigned authorization role.
    pub role: PrincipalRole,
    /// Whether this scope/principal is explicitly allowlisted for direct-message mutating tools.
    pub direct_allowlisted: bool,
    /// Explicitly granted tool names for this scope/principal.
    pub allowed_tools: Vec<String>,
    /// Unix timestamp (seconds) of last update.
    pub updated_unix: i64,
}

fn hash_bytes(mut hash: u64, bytes: &[u8]) -> u64 {
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Deterministic fingerprint of the full ordered access-rule table snapshot.
#[must_use]
pub fn access_rules_fingerprint(rules: &[AccessRule]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for rule in rules {
        for part in [
            rule.scope_key.as_bytes(),
            b"\x1f",
            rule.principal_id.as_bytes(),
            b"\x1f",
        ] {
            hash = hash_bytes(hash, part);
        }
        let role = match rule.role {
            PrincipalRole::Owner => 0_u8,
            PrincipalRole::Admin => 1,
            PrincipalRole::Member => 2,
            PrincipalRole::Blocked => 3,
        };
        hash = hash_bytes(hash, &[role, u8::from(rule.direct_allowlisted)]);
        hash = hash_bytes(hash, &rule.updated_unix.to_le_bytes());
        for tool in &rule.allowed_tools {
            hash = hash_bytes(hash, &[0x1e]);
            hash = hash_bytes(hash, tool.as_bytes());
        }
        hash = hash_bytes(hash, &[0x1d]);
    }
    hash
}

/// Persistence port for RBAC and allowlist rules (`access_rules` table).
pub trait AccessRuleRepo: Send + Sync {
    /// Delete an exact match, without wildcard fallback.
    fn delete_rule<'a>(
        &'a self,
        _scope_key: &'a str,
        _principal_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, SolenError>> {
        unsupported_admin_operation()
    }

    /// Resolves the most specific access rule for `(conversation_key, principal_id)`, if any.
    fn resolve_access<'a>(
        &'a self,
        key: &'a ConversationKey,
        principal_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<AccessRule>, SolenError>>;

    /// Inserts or updates an access rule.
    fn upsert_rule<'a>(&'a self, rule: &'a AccessRule) -> BoxFuture<'a, Result<(), SolenError>>;

    /// Lists all configured access rules in deterministic order.
    fn list_rules(&self) -> BoxFuture<'_, Result<Vec<AccessRule>, SolenError>>;

    /// Revision of the access-rule snapshot used to detect concurrent policy changes.
    ///
    /// Defaults to hashing [`Self::list_rules`]; repositories with an atomic write counter should
    /// mix it in so identical rewrites are still observable.
    fn access_revision(&self) -> BoxFuture<'_, Result<u64, SolenError>> {
        Box::pin(async move {
            let rules = self.list_rules().await?;
            Ok(access_rules_fingerprint(&rules))
        })
    }

    /// Zero-await revision token for last-moment policy gates paired with the async revision.
    ///
    /// Returns `None` when the repository cannot expose an atomic in-memory token. Both tool
    /// execution and external enrichment downloads strictly require sync tokens from both the
    /// access and conversation repositories: when either is missing, tools are Fail-Closed denied
    /// and external enrichment skips all quote/image downloads while retaining the plain-text
    /// inbound. Tokens are opaque and only compared for equality against an earlier token from
    /// the same instance; every committed rule mutation must advance them.
    fn sync_access_revision(&self) -> Option<u64> {
        None
    }
}

/// Persisted LLM provider record (`model_providers` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelProviderRecord {
    /// Stable provider identifier.
    pub id: String,
    /// Wire protocol family.
    pub kind: ProviderProtocol,
    /// Base API URL.
    pub base_url: String,
    /// Default model identifier.
    pub default_model: String,
    /// Optional dual-track secret reference (`${ENV_VAR}` or `secrets` row name).
    pub api_key_ref: Option<String>,
    /// Routing priority (lower tried first).
    pub priority: u16,
    /// Whether this provider supports bounded multimodal image inputs.
    pub supports_vision: bool,
    /// Whether this provider is enabled for routing.
    pub enabled: bool,
    /// Unix timestamp (seconds) of last update.
    pub updated_unix: i64,
}

/// Persistence port for configured LLM providers (`model_providers` table).
pub trait ModelProviderRepo: Send + Sync {
    /// Inserts or updates a provider record.
    fn upsert_provider<'a>(
        &'a self,
        provider: &'a ModelProviderRecord,
    ) -> BoxFuture<'a, Result<(), SolenError>>;

    /// Lists all enabled providers ordered by ascending `(priority, id)`.
    fn list_enabled_providers(&self)
    -> BoxFuture<'_, Result<Vec<ModelProviderRecord>, SolenError>>;
}

/// Validation failures when constructing or deserializing a [`ToolName`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ToolNameError {
    /// Tool name was empty or exceeded 64 ASCII characters.
    #[error("tool name must be 1..=64 ASCII characters")]
    InvalidLength,
    /// Tool name contained characters outside `[A-Za-z0-9_.-]` or leading/trailing separators.
    #[error(
        "tool name must use only ASCII [A-Za-z0-9_.-] and start and end with an alphanumeric char"
    )]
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
    /// Validates and constructs a [`ToolName`] (`1..=64` ASCII `[A-Za-z0-9_.-]`, alphanumeric start and end).
    ///
    /// # Errors
    /// Returns [`ToolNameError`] when empty, oversized, or containing disallowed characters or leading/trailing separators.
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, ToolNameError> {
        let s = raw.as_ref();
        if s.is_empty() || s.len() > 64 {
            return Err(ToolNameError::InvalidLength);
        }
        let valid_first = s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric());
        let valid_last = s
            .bytes()
            .next_back()
            .is_some_and(|b| b.is_ascii_alphanumeric());
        let valid_all = s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
        if !valid_first || !valid_last || !valid_all {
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

/// Default hard ceiling for a single tool response payload in bytes (`24 KiB`).
pub const MAX_TOOL_OUTPUT_BYTES: usize = 24 * 1024;
/// Default per-tool invocation timeout in milliseconds (`15s`).
pub const DEFAULT_TOOL_TIMEOUT_MS: u64 = 15_000;
/// Hard ceiling for a single tool invocation timeout in milliseconds (`60s`).
pub const MAX_TOOL_TIMEOUT_MS: u64 = 60_000;

/// Policy inputs bound to the tool list exposed to the model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolAuthorizationContext {
    /// Immutable catalog generation used for authorization.
    pub snapshot_version: u64,
    /// Visibility of the originating turn.
    pub chat_visibility: ChatVisibility,
    /// DM write permission of the caller.
    pub direct_allowlist: DirectAllowlist,
    /// Explicit grant for this tool name.
    pub tool_grant: ToolGrant,
    /// Classification observed at authorization time.
    pub expected_mutability: ToolMutability,
}

/// Context supplied to a tool invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCallContext {
    /// Registries must reject invocations without authorization.
    pub authorization: Option<ToolAuthorizationContext>,
    /// Scoped conversation key (read-only metadata; tools must never override cross-scope).
    pub conversation_key: ConversationKey,
    /// Caller's resolved role.
    pub caller_role: PrincipalRole,
    /// Authenticated caller principal identifier (used for audit/ownership without trusting LLM args).
    pub caller_id: String,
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

/// Truncates `input` at a valid UTF-8 character boundary so the returned string is `<= max_bytes`.
///
/// When truncation occurs and `max_bytes` can fit a marker suffix, appends a concise marker while
/// still keeping the total UTF-8 byte length strictly `<= max_bytes`.
#[must_use]
pub fn truncate_utf8_bytes(input: &str, max_bytes: usize) -> (String, bool) {
    const MARKER: &str = "\n[truncated]";
    if input.len() <= max_bytes {
        return (input.to_owned(), false);
    }
    let content_budget = if max_bytes >= MARKER.len() {
        max_bytes.saturating_sub(MARKER.len())
    } else {
        max_bytes
    };
    let mut out = String::with_capacity(max_bytes);
    for ch in input.chars() {
        let next_len = out.len().saturating_add(ch.len_utf8());
        if next_len > content_budget {
            break;
        }
        out.push(ch);
    }
    if max_bytes >= MARKER.len() {
        out.push_str(MARKER);
    }
    (out, true)
}

impl ToolOutput {
    /// Constructs a successful [`ToolOutput`] enforcing UTF-8-safe byte truncation.
    #[must_use]
    pub fn ok_bounded(raw: &str, max_bytes: usize) -> Self {
        let (content, truncated) = truncate_utf8_bytes(raw, max_bytes);
        Self {
            content,
            is_error: false,
            truncated,
        }
    }

    /// Constructs a tool-error [`ToolOutput`] enforcing UTF-8-safe byte truncation.
    #[must_use]
    pub fn err_bounded(raw: &str, max_bytes: usize) -> Self {
        let (content, truncated) = truncate_utf8_bytes(raw, max_bytes);
        Self {
            content,
            is_error: true,
            truncated,
        }
    }

    /// Re-bounds an existing [`ToolOutput`] so its UTF-8 byte size never exceeds `max_bytes`.
    #[must_use]
    pub fn clamp_bytes(mut self, max_bytes: usize) -> Self {
        if self.content.len() > max_bytes {
            let (content, did_truncate) = truncate_utf8_bytes(&self.content, max_bytes);
            self.content = content;
            self.truncated = self.truncated || did_truncate;
        }
        self
    }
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
    /// Invokes a named tool honoring a cooperative runtime-agnostic cancellation token.
    fn call_with_cancel<'a>(
        &'a self,
        ctx: &'a ToolCallContext,
        tool_name: &'a str,
        arguments: Value,
        cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<ToolOutput, SolenError>> {
        Box::pin(async move {
            if cancel.is_some_and(CancelTokenPort::is_cancelled) {
                return Err(SolenError::Cancelled {
                    component: "plugins",
                });
            }
            self.call(ctx, tool_name, arguments).await
        })
    }
    /// Releases transport sessions or child process trees during hot-reload or daemon shutdown.
    fn shutdown(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

/// Host-level registry aggregating [`ToolProvider`] backends with policy filtering.
pub trait ToolRegistryPort: Send + Sync {
    /// Lists tools visible to a caller in the given conversation scope.
    fn list_for_scope(&self, key: &ConversationKey, role: PrincipalRole) -> Vec<ToolSpec>;
    /// Lists one consistent generation. Static registries use generation zero.
    fn list_for_scope_versioned(
        &self,
        key: &ConversationKey,
        role: PrincipalRole,
    ) -> (u64, Vec<ToolSpec>) {
        (0, self.list_for_scope(key, role))
    }
    /// Unknown or unavailable tools cannot be granted to official scopes.
    fn lookup_tool_mutability(&self, _tool_name: &str) -> Option<ToolMutability> {
        None
    }
    /// Dispatches a tool invocation after policy and timeout enforcement.
    fn invoke<'a>(
        &'a self,
        ctx: &'a ToolCallContext,
        tool_name: &'a str,
        arguments: Value,
    ) -> BoxFuture<'a, Result<ToolOutput, SolenError>>;
    /// Dispatches a tool invocation honoring an optional runtime-agnostic cancellation token.
    fn invoke_with_cancel<'a>(
        &'a self,
        ctx: &'a ToolCallContext,
        tool_name: &'a str,
        arguments: Value,
        cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<ToolOutput, SolenError>> {
        Box::pin(async move {
            if cancel.is_some_and(CancelTokenPort::is_cancelled) {
                return Err(SolenError::Cancelled {
                    component: "plugins",
                });
            }
            self.invoke(ctx, tool_name, arguments).await
        })
    }
    /// Returns the total number of registered tools across all active providers.
    fn tool_count(&self) -> usize {
        0
    }
}

/// Single conversational message sent to an LLM provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmMessage {
    /// Message role (`system`, `user`, `assistant`, `tool`).
    pub role: String,
    /// Multimodal content blocks.
    pub blocks: Vec<ContentBlock>,
    /// Correlation identifier attached to `tool` result messages for OpenAI/Anthropic/Gemini wire APIs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    /// Optional tool name associated with a `tool` result message (used by Gemini `functionResponse`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    /// Tool calls requested by an `assistant` turn (preserves strict multi-round wire semantics).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<LlmToolCall>,
}

impl LlmMessage {
    /// Constructs a plain role + blocks message with no tool metadata.
    #[must_use]
    pub fn new(role: impl Into<String>, blocks: Vec<ContentBlock>) -> Self {
        Self {
            role: role.into(),
            blocks,
            tool_call_id: None,
            tool_name: None,
            tool_calls: Vec::new(),
        }
    }

    /// Constructs an `assistant` turn carrying model-emitted tool calls and optional prose.
    #[must_use]
    pub fn assistant_tool_calls(text: String, tool_calls: Vec<LlmToolCall>) -> Self {
        let blocks = if text.is_empty() {
            Vec::new()
        } else {
            vec![ContentBlock::Text { text }]
        };
        Self {
            role: "assistant".to_owned(),
            blocks,
            tool_call_id: None,
            tool_name: None,
            tool_calls,
        }
    }

    /// Constructs a `tool` result message correlated to a specific tool call ID and name.
    #[must_use]
    pub fn tool_result(call_id: String, tool_name: String, content: String) -> Self {
        Self {
            role: "tool".to_owned(),
            blocks: vec![ContentBlock::Text { text: content }],
            tool_call_id: Some(call_id),
            tool_name: Some(tool_name),
            tool_calls: Vec::new(),
        }
    }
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

/// Incremental event emitted while streaming an LLM response across providers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LlmStreamEvent {
    /// Incremental assistant text fragment.
    TextDelta(String),
    /// Incremental tool call fragment.
    ToolCallDelta {
        /// Zero-based tool call index within the turn.
        index: usize,
        /// Optional provider-assigned call identifier.
        call_id: Option<String>,
        /// Optional tool name fragment.
        tool_name: Option<String>,
        /// Partial JSON arguments fragment.
        arguments_delta: String,
    },
    /// Token accounting update.
    Usage(TokenUsage),
    /// Terminal completion signal.
    Done {
        /// Concrete provider identifier that completed the request.
        provider_id: String,
        /// Concrete upstream model name.
        model: String,
        /// Optional provider finish reason.
        finish_reason: Option<String>,
    },
}

/// Pure event sink receiving incremental [`LlmStreamEvent`] updates during a streaming turn.
pub trait LlmStreamSink: Send + Sync {
    /// Consumes a single streaming event without blocking the provider transport.
    fn on_event(&self, event: LlmStreamEvent);
}

/// Runtime-agnostic cancellation hook passed across Layer 0 ports (keeps L0 free of `tokio`).
pub trait CancelTokenPort: Send + Sync {
    /// Returns `true` when cancellation has already been requested.
    fn is_cancelled(&self) -> bool;
    /// Resolves as soon as cancellation is triggered.
    fn cancelled(&self) -> BoxFuture<'_, ()>;
    /// Returns an owned `'static` probe that synchronously reports the real cancellation state.
    ///
    /// The probe must agree with [`CancelTokenPort::is_cancelled`], remain valid after the
    /// borrowed port ends, and return `true` only after cancellation was requested — never for a
    /// bare waker notification. There is no default so no caller can silently fall back to a
    /// stale snapshot.
    fn cancel_probe(&self) -> Arc<dyn Fn() -> bool + Send + Sync>;
}

/// Normalized inbound message delivered from a channel adapter into the Layer 2 engine pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundMessage {
    /// Originating messaging channel.
    pub channel: ChannelKind,
    /// Canonical validated conversation scope key.
    pub conversation_key: ConversationKey,
    /// Platform-unique event identifier used for idempotency deduplication.
    pub event_id: String,
    /// Optional platform-native message ID for reply threading and message uniqueness.
    pub platform_msg_id: Option<String>,
    /// Platform sender identifier.
    pub sender_id: String,
    /// Display sender label.
    pub sender_name: String,
    /// Group vs direct chat context.
    pub visibility: ChatVisibility,
    /// Whether this message explicitly mentioned or addressed the Bot (`@Bot` / direct chat).
    pub mentions_bot: bool,
    /// Ordered multimodal content blocks.
    pub blocks: Vec<ContentBlock>,
    /// Optional logical model alias override for this turn.
    pub model_alias: Option<String>,
}

/// Explicit vision capability enum avoiding boolean parameters (`max-fn-params-bools = 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VisionCapability {
    /// At least one enabled candidate for the target model alias supports vision.
    Supported,
    /// No enabled candidate for the target model alias supports vision; skip all image downloads.
    Unsupported,
}

/// Engine-supplied revalidation hook consulted by channel enrichers before each quote or image
/// download so a policy change committed mid-enrichment stops remaining side effects. External
/// enrichment also strictly requires both sync policy tokens: when either is missing the engine
/// skips all quote/image downloads and keeps the plain-text inbound.
pub trait EnrichmentPolicyPort: Send + Sync + std::fmt::Debug {
    /// Returns `Ok(true)` only while the turn's authorization and conversation snapshot is current.
    fn is_current(&self) -> BoxFuture<'_, Result<bool, SolenError>>;
}

/// Actor-scoped bounded enrichment request invoked after RBAC, dedup, pacing, and model route resolution.
#[derive(Debug, Clone)]
pub struct EnrichmentRequest {
    /// Owned deferred enrichment descriptor created during lightweight webhook parsing.
    pub spec: DeferredEnrichment,
    /// Whether the selected model route can consume inline bounded images.
    pub vision: VisionCapability,
    /// Remaining per-turn total media byte budget (shared across debounced merged messages).
    pub max_total_media_bytes: usize,
    /// Mid-enrichment policy probe; `None` only in isolated adapter tests.
    pub policy: Option<Arc<dyn EnrichmentPolicyPort>>,
}

/// Output produced by [`InboundEnrichmentPort::enrich`] to splice into the Actor's turn blocks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnrichmentOutcome {
    /// Optional verified same-conversation quote block.
    pub quote: Option<ContentBlock>,
    /// Resolved inline bounded images or safe text placeholders (`[image omitted: ...]`).
    pub image_blocks: Vec<ContentBlock>,
    /// Total image payload bytes held by `image_blocks` (tracked against global media budget).
    pub media_bytes_held: usize,
}

/// Layer 0 port implemented by Layer 1 `solen_channels` adapters and called by Layer 2 `solen_engine`
/// inside the owning Conversation Actor (preserving per-conversation FIFO order).
pub trait InboundEnrichmentPort: Send + Sync {
    /// Channel kind served by this enricher.
    fn channel_kind(&self) -> ChannelKind;
    /// Resolves quote context and (when `vision == Supported`) bounded images under cancellation.
    fn enrich<'a>(
        &'a self,
        request: EnrichmentRequest,
        cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<EnrichmentOutcome, SolenError>>;
}

/// Layer 1 LLM routing and streaming execution port.
pub trait LlmProviderPort: Send + Sync {
    /// Whether the effective route can accept validated inline images.
    fn supports_vision_for_alias(&self, _model_alias: &str) -> VisionCapability {
        VisionCapability::Unsupported
    }

    /// Stable router or provider identifier.
    fn provider_id(&self) -> &str;
    /// Executes a completion request with failover and circuit breaking.
    fn complete<'a>(
        &'a self,
        request: &'a LlmRequest,
    ) -> BoxFuture<'a, Result<LlmResponse, SolenError>>;

    /// Executes a streaming completion request, emitting [`LlmStreamEvent`]s and honoring cancellation.
    fn complete_stream<'a>(
        &'a self,
        request: &'a LlmRequest,
        sink: Option<&'a dyn LlmStreamSink>,
        cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
        Box::pin(async move {
            if cancel.is_some_and(CancelTokenPort::is_cancelled) {
                return Err(SolenError::Cancelled {
                    component: "providers",
                });
            }
            let response = self.complete(request).await?;
            if let Some(target) = sink {
                if !response.text.is_empty() {
                    target.on_event(LlmStreamEvent::TextDelta(response.text.clone()));
                }
                if response.usage.input_tokens > 0 || response.usage.output_tokens > 0 {
                    target.on_event(LlmStreamEvent::Usage(response.usage));
                }
                target.on_event(LlmStreamEvent::Done {
                    provider_id: response.provider_id.clone(),
                    model: response.model.clone(),
                    finish_reason: Some("stop".to_owned()),
                });
            }
            Ok(response)
        })
    }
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

/// Delivery certainty reported by a channel adapter so `solen_engine` never records undelivered
/// text as sent or blindly resends partially delivered batches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryStatus {
    /// All outbound chunks were confirmed accepted by the platform.
    Delivered,
    /// One or more leading chunks were accepted, and a subsequent chunk failed permanently/transiently.
    PartialDelivered,
    /// Network timeout or ambiguous response occurred after HTTP request dispatch; delivery unknown.
    Uncertain,
}

/// Structured delivery receipt returned by [`ChannelOutboundPort::send_with_receipt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundDeliveryReceipt {
    /// Delivery certainty status.
    pub status: DeliveryStatus,
    /// Primary or last platform-assigned message ID (if returned by platform).
    pub primary_message_id: Option<String>,
    /// All platform-assigned message IDs across chunks (in send order).
    pub message_ids: Vec<String>,
    /// Exact text actually accepted by the platform (reflecting link stripping, truncation, or partial send).
    pub delivered_text: String,
}

/// Channel outbound delivery port implemented by `solen_channels`.
pub trait ChannelOutboundPort: Send + Sync {
    /// Channel kind served by this outbound adapter.
    fn channel_kind(&self) -> ChannelKind;
    /// Legacy single-send adapters confirm the original text as one delivery.
    fn send_with_receipt<'a>(
        &'a self,
        message: &'a OutboundMessage,
        cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<OutboundDeliveryReceipt, SolenError>> {
        Box::pin(async move {
            if cancel.is_some_and(CancelTokenPort::is_cancelled) {
                return Err(SolenError::Cancelled {
                    component: "channels",
                });
            }
            let primary_message_id = self.send(message).await?;
            let delivered_text = message
                .blocks
                .iter()
                .filter_map(|block| {
                    if let ContentBlock::Text { text } = block {
                        Some(text.as_str())
                    } else {
                        None
                    }
                })
                .collect::<String>();
            Ok(OutboundDeliveryReceipt {
                status: DeliveryStatus::Delivered,
                message_ids: primary_message_id.iter().cloned().collect(),
                primary_message_id,
                delivered_text,
            })
        })
    }
    /// Sends an outbound message and returns an optional platform message identifier.
    fn send<'a>(
        &'a self,
        message: &'a OutboundMessage,
    ) -> BoxFuture<'a, Result<Option<String>, SolenError>>;
}

/// Maximum number of pending message handlers per socket; control traffic bypasses this limit.
pub const MAX_WS_INBOUND_TASKS: usize = 16;

/// Explicit observable admission decision returned to Webhook channel adapters so HTTP ACK
/// reflects actual durable-dedup + non-evicting mailbox reservation state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundAdmissionOutcome {
    /// Event passed auth, rate limit, persistent dedup, and non-evicting mailbox admission.
    Accepted,
    /// Event (or one of its atomic alias keys) was already admitted earlier.
    Duplicate,
    /// Event was permanently rejected by policy (unauthorized scope, blocked principal, domain mismatch).
    Ignored {
        /// Stable machine-readable denial reason (never contains PII).
        reason: &'static str,
    },
    /// Temporary backpressure (mailbox full, rate limited, or global pending budget saturated); caller must ask platform to retry.
    Busy {
        /// Stable machine-readable busy reason.
        reason: &'static str,
    },
    /// Engine is shutting down and no longer accepting new turns.
    Closing,
}

/// Synchronous post-dedup, pre-actor-wakeup hook executed inside `admit_webhook` strictly once
/// when an event is freshly admitted and committed into its reserved mailbox slot.
///
/// Guarantees happens-before visibility (for example QQ `PassiveSeqTracker` slot activation)
/// before the Conversation Actor can dequeue the turn and invoke outbound `send`.
pub trait AdmissionCommitHook: Send + Sync {
    /// Invoked synchronously right after persistent dedup commits and before the Actor is woken.
    fn on_admitted(&self);
}

/// Owned, channel-scoped deferred enrichment descriptor carried alongside an [`InboundMessage`]
/// so webhook handlers never hold borrowed request slices or pre-fetched multi-MiB image buffers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeferredEnrichment {
    /// Originating channel kind.
    pub channel: ChannelKind,
    /// Canonical conversation key (used for strict same-conversation verification on quotes).
    pub conversation_key: ConversationKey,
    /// Platform message ID associated with this trigger.
    pub platform_msg_id: String,
    /// Optional platform quote/parent message ID to resolve inside the Actor.
    pub quote_message_id: Option<String>,
    /// Bounded list of owned image locator descriptors (Feishu `image_key` or QQ validated URL).
    pub image_locators: Vec<String>,
}

/// Admission envelope submitted by Webhook adapters into Layer 2 `solen_engine`.
pub struct WebhookAdmissionRequest {
    /// Normalized lightweight inbound message (zero pre-fetched image bytes).
    pub message: InboundMessage,
    /// Additional persistent idempotency alias keys checked and inserted atomically with `message.event_id`
    /// (for example Feishu `["message:<mid>", "event:<eid>"]` or QQ `["msg:<d.id>", "event:<outer_id>"]`).
    pub dedup_keys: Vec<String>,
    /// Optional deferred enrichment work executed inside the Conversation Actor after auth/dedup/vision check.
    pub enrichment: Option<DeferredEnrichment>,
    /// Optional synchronous hook fired once on fresh commit before waking the Actor.
    pub on_admitted: Option<Arc<dyn AdmissionCommitHook>>,
}

/// Inbound message dispatch port decoupling Layer 1 channel adapters from Layer 2 `solen_engine`.
pub trait InboundDispatchPort: Send + Sync {
    /// Compatibility bridge for simple sinks. Production sinks must forward the admission decision.
    fn admit_webhook(
        &self,
        request: WebhookAdmissionRequest,
    ) -> BoxFuture<'_, Result<InboundAdmissionOutcome, SolenError>> {
        Box::pin(async move {
            self.dispatch(request.message).await?;
            if let Some(hook) = request.on_admitted {
                hook.on_admitted();
            }
            Ok(InboundAdmissionOutcome::Accepted)
        })
    }

    /// Submits a normalized [`InboundMessage`] into the Bot dialogue pipeline.
    fn dispatch(&self, message: InboundMessage) -> BoxFuture<'_, Result<(), SolenError>>;
}

/// Authorization outcome for a reverse `WebSocket` channel upgrade request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsAuthDecision {
    /// Caller presented a valid constant-time verified token.
    Authorized,
    /// Caller lacked a token or failed constant-time verification (Fail-Closed).
    Unauthorized,
}

/// Outbound UTF-8 text frame sink bound to a single accepted reverse `WebSocket` session.
pub trait WsFrameSender: Send + Sync {
    /// Enqueues a UTF-8 text frame for delivery over the active `WebSocket` connection.
    ///
    /// # Errors
    /// Returns [`SolenError::Transient`] if the outbound queue is full or the session closed.
    fn send_text(&self, payload: String) -> Result<(), SolenError>;
    /// Requests orderly closure of the underlying `WebSocket` session.
    fn close(&self);
}

/// Reverse `WebSocket` ingress port decoupling Layer 2 `solen_control` from Layer 1 channel adapters.
pub trait ReverseWsIngressPort: Send + Sync + 'static {
    /// Handle control frames immediately, returning only deferred work for the session pool.
    ///
    /// # Errors
    /// Returns the adapter's validation error before any work is queued.
    fn prepare_text_frame(
        self: std::sync::Arc<Self>,
        connection_id: u64,
        payload: String,
    ) -> Result<Option<BoxFuture<'static, Result<(), SolenError>>>, SolenError> {
        Ok(Some(Box::pin(async move {
            self.on_text_frame(connection_id, payload).await
        })))
    }

    /// Channel kind served by this reverse `WebSocket` endpoint.
    fn channel_kind(&self) -> ChannelKind;
    /// Control-plane route path (for example `"/channels/onebot/ws"`).
    fn mount_path(&self) -> &str;
    /// Maximum inbound `WebSocket` frame/message byte ceiling to guard against OOM.
    fn max_frame_bytes(&self) -> usize;
    /// Constant-time token verification using `Authorization: Bearer <token>` or `?access_token=`.
    fn authorize<'a>(
        &'a self,
        authorization_header: Option<&'a str>,
        query_access_token: Option<&'a str>,
    ) -> BoxFuture<'a, Result<WsAuthDecision, SolenError>>;
    /// Registers an accepted reverse `WebSocket` session and returns its unique connection ID.
    fn on_connected(&self, sender: Arc<dyn WsFrameSender>) -> u64;
    /// Handles a single inbound UTF-8 text frame from `connection_id`.
    fn on_text_frame(
        &self,
        connection_id: u64,
        payload: String,
    ) -> BoxFuture<'_, Result<(), SolenError>>;
    /// Cleans up state when `connection_id` disconnects.
    fn on_disconnected(&self, connection_id: u64);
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

/// Canonical HTTP status codes returned by a Layer 1 [`WebhookIngressPort`] implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebhookHttpStatus {
    /// Request verified and accepted or intentionally acknowledged (`200 OK`).
    Ok,
    /// Malformed JSON, duplicate security fields, or unsupported protocol opcode (`400 Bad Request`).
    BadRequest,
    /// Signature, timestamp replay window, or verification credential failed (`401 Unauthorized`).
    Unauthorized,
    /// Channel misconfigured or operation explicitly forbidden (`403 Forbidden`).
    Forbidden,
    /// Rate limit exceeded on an unauthenticated/challenge path (`429 Too Many Requests`).
    TooManyRequests,
    /// Temporary downstream backpressure, secret/storage outage, or shutting down (`503 Service Unavailable`).
    ServiceUnavailable,
}

/// Platform-agnostic webhook HTTP request headers and raw body bytes forwarded from `solen_control`.
///
/// Implements redacted `Debug` (prints only header presence and body length, never raw bytes or values).
#[derive(Clone, Copy)]
pub struct WebhookRequest<'a> {
    /// Single-value primary signature header mapped by channel declaration.
    pub signature: Option<&'a str>,
    /// Single-value timestamp header mapped by channel declaration.
    pub timestamp: Option<&'a str>,
    /// Single-value optional nonce header (Feishu `X-Lark-Request-Nonce`).
    pub nonce: Option<&'a str>,
    /// Single-value optional auxiliary header (Feishu `X-Lark-Verification-Token` or QQ `X-Bot-Appid`).
    pub auxiliary: Option<&'a str>,
    /// Exact raw HTTP request body bytes (never re-serialized before cryptographic verification).
    pub body: &'a [u8],
}

/// Header names declared by a Layer 1 channel adapter so Layer 2 `solen_control` extracts
/// single-valued headers without hardcoding platform parsing logic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebhookHeaderSpec {
    /// Primary cryptographic signature header name (lowercase ASCII).
    pub signature: &'static str,
    /// Signature timestamp header name (lowercase ASCII).
    pub timestamp: &'static str,
    /// Optional nonce header name (lowercase ASCII).
    pub nonce: Option<&'static str>,
    /// Optional auxiliary header name (lowercase ASCII).
    pub auxiliary: Option<&'static str>,
}

/// Structured webhook HTTP response returned to the platform callback sender.
///
/// Implements redacted `Debug` (prints only HTTP status and body byte length, never challenge/tokens).
#[derive(Clone, PartialEq, Eq)]
pub struct WebhookResponse {
    /// HTTP status code mapped by `solen_control`.
    pub status: WebhookHttpStatus,
    /// JSON response body string.
    pub body: String,
}

/// Signed webhook ingress port decoupling HTTP handlers (`solen_control`) from channel adapters.
pub trait WebhookIngressPort: Send + Sync + 'static {
    /// Channel kind served by this webhook endpoint.
    fn channel_kind(&self) -> ChannelKind;
    /// Control-plane mount path (for example `"/channels/feishu/webhook"`).
    fn mount_path(&self) -> &str;
    /// Maximum raw HTTP request body bytes accepted before returning `413 Payload Too Large`.
    fn max_body_bytes(&self) -> usize;
    /// End-to-end request lifecycle deadline in milliseconds (default `2500` ms).
    fn request_deadline_ms(&self) -> u64;
    /// Header names extracted as strictly single-valued headers by Layer 2.
    fn header_spec(&self) -> WebhookHeaderSpec;
    /// Verifies signature/replay window and handles one raw webhook callback payload.
    fn handle_webhook<'a>(
        &'a self,
        request: WebhookRequest<'a>,
    ) -> BoxFuture<'a, Result<WebhookResponse, SolenError>>;
}

impl std::fmt::Debug for WebhookRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookRequest")
            .field("signature", &self.signature.is_some())
            .field("timestamp", &self.timestamp.is_some())
            .field("nonce", &self.nonce.is_some())
            .field("auxiliary", &self.auxiliary.is_some())
            .field("body_len", &self.body.len())
            .finish()
    }
}
impl std::fmt::Debug for WebhookResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookResponse")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Schedule kind for optional `reminders` jobs (`scheduled_jobs` table).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleKind {
    /// Fires once at `next_run_at` and is disabled atomically upon claim.
    Once,
    /// Fires repeatedly according to a validated 5-field UTC cron expression.
    Cron,
}

impl ScheduleKind {
    /// Returns the canonical database identifier (`once` or `cron`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Once => "once",
            Self::Cron => "cron",
        }
    }

    /// Parses a stored schedule kind string.
    #[must_use]
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "once" => Some(Self::Once),
            "cron" => Some(Self::Cron),
            _ => None,
        }
    }
}

/// Input payload for creating a new persisted reminder job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewScheduledJob {
    /// Unique job identifier.
    pub id: String,
    /// Owning conversation scope key (locked to the calling conversation).
    pub conversation_key: ConversationKey,
    /// Authenticated principal identifier who created the reminder.
    pub created_by: String,
    /// One-shot vs 5-field cron schedule.
    pub schedule_kind: ScheduleKind,
    /// Validated 5-field UTC cron expression when `schedule_kind == ScheduleKind::Cron`.
    pub cron_expr: Option<String>,
    /// Next scheduled execution Unix timestamp (seconds).
    pub next_run_at: i64,
    /// Reminder message payload delivered when due.
    pub payload_text: String,
    /// Creation timestamp (Unix seconds).
    pub now_unix: i64,
}

/// Persisted reminder job decoupled from the main conversation turn pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledJob {
    /// Unique job identifier.
    pub id: String,
    /// Target conversation where the reminder will be pushed via [`ChannelOutboundPort`].
    pub conversation_key: ConversationKey,
    /// Principal who created the reminder.
    pub created_by: String,
    /// One-shot vs recurring 5-field cron.
    pub schedule_kind: ScheduleKind,
    /// Validated 5-field cron expression (`None` for one-shot reminders).
    pub cron_expr: Option<String>,
    /// Next scheduled execution Unix timestamp (seconds).
    pub next_run_at: i64,
    /// Reminder text payload.
    pub payload_text: String,
    /// Whether this job is currently active (`false` once cancelled or one-shot fired).
    pub enabled: bool,
    /// Unix timestamp of the most recent firing, if any.
    pub last_run_at: Option<i64>,
    /// Creation timestamp (Unix seconds).
    pub created_at: i64,
    /// Last modification timestamp (Unix seconds).
    pub updated_at: i64,
}

/// Persistence port for the optional `reminders` feature (`scheduled_jobs`).
pub trait ReminderStorePort: Send + Sync {
    /// Persists a newly created reminder job and returns the stored record.
    fn create_job<'a>(
        &'a self,
        job: &'a NewScheduledJob,
    ) -> BoxFuture<'a, Result<ScheduledJob, SolenError>>;

    /// Lists enabled reminder jobs scoped strictly to `conversation_key`.
    fn list_jobs_for_conversation<'a>(
        &'a self,
        conversation_key: &'a ConversationKey,
    ) -> BoxFuture<'a, Result<Vec<ScheduledJob>, SolenError>>;

    /// Disables a reminder job only when it belongs to `conversation_key`; returns `true` if cancelled.
    fn cancel_job_for_conversation<'a>(
        &'a self,
        conversation_key: &'a ConversationKey,
        job_id: &'a str,
        now_unix: i64,
    ) -> BoxFuture<'a, Result<bool, SolenError>>;

    /// Atomically claims up to `limit` due jobs (`enabled = 1 AND next_run_at <= now_unix`),
    /// disabling one-shot jobs or advancing recurring cron jobs in a single transaction to prevent
    /// duplicate delivery across concurrent ticks or restarts.
    fn claim_due_jobs(
        &self,
        now_unix: i64,
        limit: usize,
    ) -> BoxFuture<'_, Result<Vec<ScheduledJob>, SolenError>>;
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_TOOL_OUTPUT_BYTES, SecretValue, ToolName, ToolNameError, ToolOutput,
        truncate_utf8_bytes,
    };

    #[test]
    fn truncate_utf8_bytes_preserves_multibyte_boundaries_and_cap() {
        let short = "hello 世界";
        let (unchanged, truncated) = truncate_utf8_bytes(short, 64);
        assert_eq!(unchanged, short);
        assert!(!truncated);

        // Multi-byte CJK + emoji payload exceeding 24 KiB must truncate cleanly on UTF-8 boundary.
        let large = "你好🚀".repeat(5_000);
        assert!(large.len() > MAX_TOOL_OUTPUT_BYTES);
        let out = ToolOutput::ok_bounded(&large, MAX_TOOL_OUTPUT_BYTES);
        assert!(out.truncated);
        assert!(!out.is_error);
        assert!(out.content.len() <= MAX_TOOL_OUTPUT_BYTES);
        assert!(out.content.ends_with("\n[truncated]"));
        assert!(std::str::from_utf8(out.content.as_bytes()).is_ok());

        // Very small cap below marker length still respects exact byte bound.
        let (tiny, tiny_trunc) = truncate_utf8_bytes("你好世界", 5);
        assert!(tiny_trunc);
        assert!(tiny.len() <= 5);
        assert_eq!(tiny, "你");
    }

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
        assert_eq!(
            ToolName::parse("trailing."),
            Err(ToolNameError::InvalidCharacters)
        );
        assert_eq!(
            ToolName::parse("trailing-"),
            Err(ToolNameError::InvalidCharacters)
        );
        assert_eq!(
            ToolName::parse("trailing_"),
            Err(ToolNameError::InvalidCharacters)
        );
        assert_eq!(
            ToolName::parse("a")
                .expect("single char tool name")
                .as_str(),
            "a"
        );
        assert!(serde_json::from_str::<ToolName>(r#""bad\nname""#).is_err());
        assert!(serde_json::from_str::<ToolName>(r#""trailing.""#).is_err());
        assert!(serde_json::from_str::<ToolName>(r#""valid.tool""#).is_ok());
    }
}

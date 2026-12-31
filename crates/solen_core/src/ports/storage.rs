//! Storage, access-rule, secret, provider, and schema-inspection persistence ports.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{
    BoxFuture, ConversationListQuery, ConversationPage, ConversationPatch, MuteState,
    unsupported_admin_operation,
};
use crate::channel::{ChannelKind, ConversationKey};
use crate::config::ProviderProtocol;
use crate::error::SolenError;
use crate::policy::PrincipalRole;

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

/// Transaction-time authorization and mute guard attached only to suppressed group-message commits.
///
/// Inside each `SQLite` write attempt, storage verifies the conversation is unmuted and every
/// surviving principal remains effectively authorized before touching `conversations` or inserting
/// any message row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuppressedCommitGuard {
    /// Deduplicated non-cancelled surviving batch principals to verify inside the write transaction.
    pub principals: Vec<String>,
}

/// Activity and confirmed timeline rows sharing one commit boundary.
pub struct TurnWrite<'a> {
    /// Scope shared by every row.
    pub key: &'a ConversationKey,
    /// Trust domain for the scope.
    pub channel: ChannelKind,
    /// Masked title used only on creation.
    pub title: String,
    /// Activity timestamp in Unix seconds.
    pub now: i64,
    /// Timeline order, including only confirmed assistant content.
    pub messages: Vec<StoredMessage>,
    /// Additional confirmed platform message IDs belonging to the self-authored assistant row.
    pub extra_self_platform_msg_ids: Vec<String>,
    /// Optional transaction-time guard used only for suppressed ambient group-message commits.
    pub suppressed_guard: Option<SuppressedCommitGuard>,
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
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        self.commit_turn(TurnWrite {
            key,
            channel,
            title,
            now,
            messages: Vec::new(),
            extra_self_platform_msg_ids: Vec::new(),
            suppressed_guard: None,
        })
    }

    /// Commit the touch and all rows atomically. Never retry external delivery here.
    fn commit_turn<'a>(&'a self, turn: TurnWrite<'a>) -> BoxFuture<'a, Result<(), SolenError>>;

    /// Checks the full timeline, including assistant rows and secondary IDs, for a platform ID in this scope.
    /// Unlike event keys, committed platform IDs remain unique after the ingress TTL expires.
    fn has_platform_message<'a>(
        &'a self,
        key: &'a ConversationKey,
        platform_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, SolenError>>;

    /// Returns `true` only when `(key, platform_id)` resolves to a self-authored (`is_self = true`)
    /// assistant message in `key` (primary table authoritative over secondary alias IDs).
    fn is_self_platform_message<'a>(
        &'a self,
        _key: &'a ConversationKey,
        _platform_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, SolenError>> {
        Box::pin(async { Ok(false) })
    }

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

/// Health classification returned by a strictly read-only storage inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageInspectionStatus {
    /// Database file or data directory does not exist yet.
    Uninitialized,
    /// Database exists but fails integrity/open checks.
    Corrupted,
    /// Database opens cleanly but its schema is older than this binary supports.
    NeedsMigration,
    /// Schema version is newer than this binary; open must fail closed.
    SchemaVersionTooNew,
    /// Database schema matches the current binary version.
    Healthy,
}

impl StorageInspectionStatus {
    /// Returns the stable machine-readable status identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Uninitialized => "uninitialized",
            Self::Corrupted => "corrupted",
            Self::NeedsMigration => "needs_migration",
            Self::SchemaVersionTooNew => "schema_version_too_new",
            Self::Healthy => "healthy",
        }
    }

    /// Returns `true` only when the database is present, current, and usable.
    #[must_use]
    pub const fn is_healthy(self) -> bool {
        matches!(self, Self::Healthy)
    }
}

/// Redacted read-only storage inspection result shared by `inspect_readonly` and `solen doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageInspection {
    /// Classification of the on-disk database.
    pub status: StorageInspectionStatus,
    /// Detected `meta.schema_version`, if readable.
    pub schema_version: Option<u32>,
    /// Schema version compiled into the inspecting binary.
    pub expected_schema_version: u32,
    /// Safe diagnostic detail (never contains database contents or secrets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl StorageInspection {
    /// Returns `true` only when the inspected database is healthy.
    #[must_use]
    pub const fn is_healthy(&self) -> bool {
        self.status.is_healthy()
    }
}

#[cfg(test)]
mod tests {
    use super::{SecretValue, StorageInspection, StorageInspectionStatus};

    #[test]
    fn secret_value_redacts_debug_output() {
        let secret = SecretValue::new("sk-synthetic-10001");
        assert_eq!(secret.expose(), "sk-synthetic-10001");
        let dbg = format!("{secret:?}");
        assert_eq!(dbg, "SecretValue(<redacted>)");
        assert!(!dbg.contains("10001"));
    }

    #[test]
    fn storage_inspection_status_helpers() {
        assert!(StorageInspectionStatus::Healthy.is_healthy());
        assert!(!StorageInspectionStatus::Corrupted.is_healthy());
        let inspection = StorageInspection {
            status: StorageInspectionStatus::NeedsMigration,
            schema_version: Some(3),
            expected_schema_version: 4,
            detail: None,
        };
        assert!(!inspection.is_healthy());
        assert_eq!(inspection.status.as_str(), "needs_migration");
    }
}

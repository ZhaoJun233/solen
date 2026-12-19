//! Transport-independent administrative commands and safe response projections.

use super::{
    AccessRule, BoxFuture, ConversationRecord, MemoryFact, RuntimeStatusSnapshot, ScheduledJob,
    SecretValue,
};
use crate::channel::{ChannelKind, ConversationKey};
use crate::config::{ConversationPacingOverride, ProviderProtocol};
use crate::error::SolenError;
use crate::redaction::redact_text_shape;
use serde::{Deserialize, Deserializer, Serialize};

/// Control failures carry stable public codes. Domain details stay inside the process.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ControlPortError {
    /// Request validation failed.
    #[error("invalid request ({code}): {message}")]
    InvalidRequest {
        /// Stable reason.
        code: &'static str,
        /// Safe diagnostic.
        message: String,
    },
    /// Administrative policy refused the operation.
    #[error("forbidden ({code}): {message}")]
    Forbidden {
        /// Stable reason.
        code: &'static str,
        /// Safe diagnostic.
        message: String,
    },
    /// The scoped resource does not exist.
    #[error("resource not found ({code})")]
    NotFound {
        /// Missing resource kind.
        code: &'static str,
    },
    /// Another operation or name prevents the change.
    #[error("conflict ({code}): {message}")]
    Conflict {
        /// Stable reason.
        code: &'static str,
        /// Safe diagnostic.
        message: String,
    },
    /// Cooldown has not elapsed.
    #[error("rate limited ({code})")]
    RateLimited {
        /// Stable reason.
        code: &'static str,
        /// Minimum retry delay.
        retry_after_secs: u64,
    },
    /// Unavailable at build time or disabled by configuration.
    #[error("feature disabled ({code})")]
    FeatureDisabled {
        /// Stable reason.
        code: &'static str,
    },
    /// Existing domain classification.
    #[error(transparent)]
    Domain(#[from] SolenError),
}

/// Whether the Prometheus endpoint shares the control credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetricsAuthMode {
    /// Public scrape endpoint.
    Public,
    /// Require control credentials.
    RequireBearer,
}

/// Immutable digest captured once before the listener starts.
pub trait ControlAuthPort: Send + Sync {
    /// `None` means all protected operations must fail closed.
    fn expected_token_sha256(&self) -> Option<[u8; 32]>;
}

/// Strict keyset boundary, ordered by descending timestamp then ascending key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationCursor {
    /// Last visible activity time.
    pub cursor_last_active_unix: i64,
    /// Last visible key within that second.
    pub cursor_conversation_key: ConversationKey,
}

/// Trust domain filter independent of channel selection.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConversationDomain {
    /// All non-official scopes.
    Private,
    /// Only official scopes.
    Official,
}

/// Validated, bounded page request.
#[derive(Debug, Clone)]
pub struct ConversationListQuery {
    /// Inclusive range 1 through 100.
    pub limit: usize,
    /// Exclusive boundary from the preceding page.
    pub cursor: Option<ConversationCursor>,
    /// Exact channel filter.
    pub channel: Option<ChannelKind>,
    /// Exact mute filter.
    pub muted: Option<bool>,
    /// Trust domain restriction.
    pub domain: Option<ConversationDomain>,
}

/// Conversation metadata without messages or summary text.
pub type ConversationSummaryItem = ConversationRecord;

/// A continuation is present only if another matching row exists.
#[derive(Debug, Serialize)]
pub struct ConversationPage {
    /// Visible rows.
    pub items: Vec<ConversationSummaryItem>,
    /// Exclusive continuation.
    pub next_cursor: Option<ConversationCursor>,
}

/// Preserve the distinction between a missing JSON field and explicit null.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum FieldPatch<T> {
    /// Omitted field.
    #[default]
    Unchanged,
    /// Restore the default.
    Clear,
    /// Replace with the supplied value.
    Set(T),
}
impl<'de, T: Deserialize<'de>> Deserialize<'de> for FieldPatch<T> {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        Ok(Option::<T>::deserialize(de)?.map_or(Self::Clear, Self::Set))
    }
}

/// Atomic partial update. Clearing `muted` restores `false`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConversationPatch {
    /// Reply suppression.
    pub muted: FieldPatch<bool>,
    /// Persona selection.
    pub persona_id: FieldPatch<String>,
    /// Logical model selection.
    pub model_override: FieldPatch<String>,
    /// Per-scope pacing.
    pub pacing: FieldPatch<ConversationPacingOverride>,
}
impl ConversationPatch {
    /// # Errors
    /// Rejects empty, invalid or unauthorized changes before any mutation.
    pub fn validate(&self, key: &ConversationKey) -> Result<(), SolenError> {
        let invalid = || SolenError::Permanent {
            component: "control",
            detail: "Invalid conversation patch".into(),
        };
        let invalid_text = [&self.persona_id, &self.model_override].into_iter().any(|field| {
            matches!(field, FieldPatch::Set(value) if value.chars().count() > 128 || value.chars().any(char::is_control))
        });
        if self == &Self::default() || invalid_text {
            return Err(invalid());
        }
        if let FieldPatch::Set(pacing) = &self.pacing {
            if key.is_official() && pacing.interjection_enabled == Some(true) {
                return Err(SolenError::PolicyDenied {
                    component: "control",
                    reason: "official_domain_forbidden",
                });
            }
            pacing.validate().map_err(|_err| invalid())?;
        }
        Ok(())
    }
}

/// Rolling summary metadata safe to expose without exposing its contents.
#[derive(Default, Serialize)]
pub struct SummaryWatermark {
    /// Whether a summary exists.
    pub present: bool,
    /// Highest covered message.
    pub covered_until_msg_id: Option<i64>,
    /// Last summary update.
    pub updated_unix: Option<i64>,
    /// Unicode scalar count.
    pub chars: usize,
}
/// Metadata for one conversation.
#[derive(Serialize)]
pub struct ConversationDetail {
    /// Current overrides and activity.
    #[serde(flatten)]
    pub conversation: ConversationRecord,
    /// Summary shape only.
    pub summary: SummaryWatermark,
}

/// Registered outbound channel.
#[derive(Serialize, Deserialize)]
pub struct ChannelStatus {
    /// Channel trust boundary.
    pub kind: ChannelKind,
    /// Adapter label.
    pub label: String,
}
/// Provider routing data with credentials and endpoints excluded by construction.
#[derive(Serialize, Deserialize)]
pub struct ProviderStatus {
    /// Logical provider name.
    pub id: String,
    /// Protocol family.
    pub kind: ProviderProtocol,
    /// Default upstream model.
    pub default_model: String,
    /// Failover order.
    pub priority: u16,
    /// Image support.
    pub supports_vision: bool,
    /// Live circuit breaker state.
    pub circuit_state: String,
}
/// Actor mailbox pressure counters.
#[derive(Serialize, Deserialize)]
pub struct BackpressureStatus {
    /// Incoming work refused.
    pub dropped_turns: u64,
    /// Saturation events, including evictions.
    pub mailbox_full: u64,
}
/// Runtime capabilities and counters.
#[derive(Serialize, Deserialize)]
pub struct ControlRuntime {
    /// Live registry sizes.
    #[serde(flatten)]
    pub counts: RuntimeStatusSnapshot,
    /// Binary capability.
    pub reminders_compiled: bool,
    /// Effective runtime capability.
    pub reminders_enabled: bool,
    /// Actor saturation.
    pub backpressure: BackpressureStatus,
}
/// Safe administrative status projection.
#[derive(Serialize, Deserialize)]
pub struct ControlStatus {
    /// Runtime counters.
    pub runtime: ControlRuntime,
    /// Outbound adapters.
    pub channels: Vec<ChannelStatus>,
    /// Selectable providers.
    pub providers: Vec<ProviderStatus>,
}
/// Minimal reminder metadata safe to expose to the browser; payload and creator are excluded by construction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReminderMetadata {
    /// Reminder identifier.
    pub id: String,
    /// Display-redacted conversation scope key.
    pub conversation_key_masked: String,
    /// One-shot vs recurring cron.
    pub schedule_kind: super::ScheduleKind,
    /// Validated 5-field UTC cron expression when recurring.
    pub cron_expr: Option<String>,
    /// Next scheduled execution Unix timestamp (seconds).
    pub next_run_at: i64,
    /// Most recent firing Unix timestamp (seconds), if any.
    pub last_run_at: Option<i64>,
    /// Whether the reminder is currently active.
    pub enabled: bool,
    /// Creation Unix timestamp (seconds).
    pub created_at: i64,
    /// Last modification Unix timestamp (seconds).
    pub updated_at: i64,
}
impl ReminderMetadata {
    /// Strips payload text and creator identity while redacting the conversation key.
    #[must_use]
    pub fn from_job(job: ScheduledJob) -> Self {
        Self {
            id: job.id,
            conversation_key_masked: redact_text_shape(job.conversation_key.as_str()),
            schedule_kind: job.schedule_kind,
            cron_expr: job.cron_expr,
            next_run_at: job.next_run_at,
            last_run_at: job.last_run_at,
            enabled: job.enabled,
            created_at: job.created_at,
            updated_at: job.updated_at,
        }
    }
}
/// Committed MCP registry change.
#[derive(Serialize)]
pub struct ReloadResult {
    /// Successful snapshot switch.
    pub reloaded: bool,
    /// All tool providers.
    pub provider_count: usize,
    /// Total registered tools.
    pub tool_count: usize,
    /// Current MCP provider count.
    pub mcp_servers_active: usize,
    /// Retired MCP provider count.
    pub retired_mcp_providers: usize,
}

/// Object-safe admin operation.
pub type ControlFuture<'a, T> = BoxFuture<'a, Result<T, ControlPortError>>;

/// Composition-root facade. Storage and runtime handles remain behind this boundary.
pub trait ControlAdminPort: Send + Sync {
    /// Project safe runtime counters.
    fn status(&self) -> ControlFuture<'_, ControlStatus>;
    /// Read one metadata page.
    fn conversations(&self, query: ConversationListQuery) -> ControlFuture<'_, ConversationPage>;
    /// Read metadata and summary watermark.
    fn conversation(&self, key: ConversationKey) -> ControlFuture<'_, ConversationDetail>;
    /// Atomically apply only the specified fields.
    fn patch(
        &self,
        key: ConversationKey,
        patch: ConversationPatch,
    ) -> ControlFuture<'_, ConversationRecord>;
    /// Clear summary and invalidate active context.
    fn clear_context(&self, key: ConversationKey) -> ControlFuture<'_, ()>;
    /// List or search within one scope.
    fn facts(
        &self,
        scope: ConversationKey,
        q: String,
        limit: usize,
    ) -> ControlFuture<'_, Vec<MemoryFact>>;
    /// Read deterministic rule order.
    fn rules(&self, scope: Option<String>) -> ControlFuture<'_, Vec<AccessRule>>;
    /// Write a validated rule.
    fn put_rule(&self, rule: AccessRule) -> ControlFuture<'_, ()>;
    /// Delete one exact rule.
    fn delete_rule(&self, scope: String, principal: String) -> ControlFuture<'_, ()>;
    /// Read names only.
    fn secret_names(&self) -> ControlFuture<'_, Vec<String>>;
    /// Returns whether rotation requires a restart.
    fn put_secret(&self, name: String, value: SecretValue, now: i64) -> ControlFuture<'_, bool>;
    /// Delete an unprotected credential.
    fn delete_secret(&self, name: String) -> ControlFuture<'_, ()>;
    /// Reload the bound MCP configuration.
    fn reload_mcp(&self) -> ControlFuture<'_, ReloadResult>;
    /// Check whether reminder operations are available.
    fn reminders_enabled(&self) -> bool;
    /// List active reminders in one conversation as a redacted metadata projection.
    fn reminders(&self, key: ConversationKey) -> ControlFuture<'_, Vec<ReminderMetadata>>;
    /// Cancel a reminder in one conversation.
    fn cancel_reminder(&self, key: ConversationKey, id: String, now: i64) -> ControlFuture<'_, ()>;
}

#[cfg(test)]
mod tests {
    use super::{ConversationPatch, FieldPatch, ReminderMetadata};
    use crate::channel::ConversationKey;
    use crate::ports::{ScheduleKind, ScheduledJob};
    #[test]
    fn reminder_metadata_projection_strips_payload_and_creator() {
        let job = ScheduledJob {
            id: "job-10001".into(),
            conversation_key: ConversationKey::parse("group:10001").expect("scope"),
            created_by: "synthetic-creator-probe-10001".into(),
            schedule_kind: ScheduleKind::Cron,
            cron_expr: Some("0 9 * * *".into()),
            next_run_at: 4_000_000_000,
            payload_text: "synthetic-payload-probe-10001".into(),
            enabled: true,
            last_run_at: None,
            created_at: 100,
            updated_at: 200,
        };
        let value = serde_json::to_value(ReminderMetadata::from_job(job)).expect("metadata json");
        let object = value.as_object().expect("object");
        let keys = object
            .keys()
            .map(String::as_str)
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            keys,
            std::collections::BTreeSet::from([
                "conversation_key_masked",
                "created_at",
                "cron_expr",
                "enabled",
                "id",
                "last_run_at",
                "next_run_at",
                "schedule_kind",
                "updated_at",
            ])
        );
        assert_eq!(
            object.get("conversation_key_masked"),
            Some(&serde_json::json!("<redacted chars=11 bytes=11>"))
        );
        assert_eq!(
            object.get("schedule_kind"),
            Some(&serde_json::json!("cron"))
        );
        let text = value.to_string();
        for forbidden in [
            "payload_text",
            "created_by",
            "synthetic-payload-probe-10001",
            "synthetic-creator-probe-10001",
            "group:10001",
        ] {
            assert!(!text.contains(forbidden), "leaked {forbidden}");
        }
    }
    #[test]
    fn patch_preserves_null_false_and_missing_fields() {
        let patch: ConversationPatch = serde_json::from_str(
            r#"{"muted":false,"persona_id":null,"pacing":{"interjection_enabled":true}}"#,
        )
        .expect("patch");
        assert_eq!(patch.muted, FieldPatch::Set(false));
        assert_eq!(patch.persona_id, FieldPatch::Clear);
        assert_eq!(patch.model_override, FieldPatch::Unchanged);
        assert!(
            patch
                .validate(&ConversationKey::parse("local:test").expect("local"))
                .is_ok()
        );
        assert!(
            patch
                .validate(&ConversationKey::parse("OFFICIAL:group:10001").expect("official"))
                .is_err()
        );
        for raw in [
            r#"{"muted":true,"muted":false}"#,
            r#"{"pacing":{"unknown":true}}"#,
        ] {
            assert!(serde_json::from_str::<ConversationPatch>(raw).is_err());
        }
    }
}

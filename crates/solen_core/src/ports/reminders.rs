//! Optional scheduled reminder job DTOs and persistence port.

use serde::{Deserialize, Serialize};

use super::BoxFuture;
use crate::channel::ConversationKey;
use crate::error::SolenError;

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

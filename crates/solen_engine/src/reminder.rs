//! Decoupled background reminder dispatcher (`feature = "reminders"`).
//!
//! Periodically claims due reminders atomically through [`ReminderStorePort`] using the injected
//! [`TimeSource`] and delivers them via [`ChannelOutboundPort`], completely independent of the
//! main `ConversationSupervisor` turn pipeline.

use std::collections::BTreeMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Arc;
use std::time::Duration;

use aster_forge_utils::time::TimeSource;
use solen_core::channel::{ChannelKind, ConversationKey};
use solen_core::content::ContentBlock;
use solen_core::ports::{
    ChannelOutboundPort, ConversationRepo, OutboundMessage, ReminderStorePort, ScheduledJob,
};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::supervisor::read_now_unix;

/// Default maximum due reminders claimed per poll tick.
pub const DEFAULT_REMINDER_BATCH_LIMIT: usize = 32;

/// Summary returned by a single [`ReminderDispatcher::tick_once`] cycle.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReminderTickReport {
    /// Number of due jobs atomically claimed from storage.
    pub claimed: usize,
    /// Number of claimed jobs successfully delivered to their target channel.
    pub delivered: usize,
    /// Number of claimed jobs whose outbound delivery failed (logged safely without crashing).
    pub failed: usize,
    /// Claimed jobs left unattempted when shutdown interrupted the batch.
    pub unsent: usize,
}

/// Decoupled periodic dispatcher pushing due reminders through [`ChannelOutboundPort`].
pub struct ReminderDispatcher {
    store: Arc<dyn ReminderStorePort>,
    channels: BTreeMap<ChannelKind, Arc<dyn ChannelOutboundPort>>,
    conversations: Option<Arc<dyn ConversationRepo>>,
    time_source: Arc<dyn TimeSource>,
    poll_interval: Duration,
    batch_limit: usize,
}

impl std::fmt::Debug for ReminderDispatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReminderDispatcher")
            .field("channel_count", &self.channels.len())
            .field("poll_interval", &self.poll_interval)
            .field("batch_limit", &self.batch_limit)
            .finish_non_exhaustive()
    }
}

impl ReminderDispatcher {
    /// Constructs a [`ReminderDispatcher`] over pure Layer 0 ports.
    #[must_use]
    pub fn new(
        store: Arc<dyn ReminderStorePort>,
        channels: BTreeMap<ChannelKind, Arc<dyn ChannelOutboundPort>>,
        conversations: Option<Arc<dyn ConversationRepo>>,
        time_source: Arc<dyn TimeSource>,
        poll_interval: Duration,
    ) -> Self {
        Self {
            store,
            channels,
            conversations,
            time_source,
            poll_interval: poll_interval.max(Duration::from_millis(50)),
            batch_limit: DEFAULT_REMINDER_BATCH_LIMIT,
        }
    }

    /// Executes a single atomic claim-and-deliver cycle at the current injected clock reading.
    pub async fn tick_once(&self) -> ReminderTickReport {
        self.tick_with_cancel(&CancellationToken::new()).await
    }

    async fn claim_due(&self, token: &CancellationToken) -> Vec<ScheduledJob> {
        if token.is_cancelled() {
            return Vec::new();
        }
        let now_unix = read_now_unix(&*self.time_source);
        // Dropping this future on cancellation rolls back any uncommitted claim transaction.
        tokio::select! {biased;
            ()=token.cancelled()=>Vec::new(),
            result=self.store.claim_due_jobs(now_unix,self.batch_limit)=>match result {
                Ok(jobs)=>jobs,
                Err(err)=>{
                    aster_forge_logging::warn!(
                        error_kind=err.kind().as_str(),
                        "reminder dispatcher failed to claim due jobs"
                    );
                    Vec::new()
                }
            }
        }
    }

    pub(crate) async fn tick_with_cancel(&self, token: &CancellationToken) -> ReminderTickReport {
        let claimed_jobs = self.claim_due(token).await;
        self.dispatch_claimed(&claimed_jobs, token).await
    }

    pub(crate) async fn dispatch_claimed(
        &self,
        claimed_jobs: &[ScheduledJob],
        token: &CancellationToken,
    ) -> ReminderTickReport {
        let cancel = crate::supervisor::EngineCancelAdapter {
            token: token.clone(),
        };
        let mut report = ReminderTickReport {
            claimed: claimed_jobs.len(),
            ..ReminderTickReport::default()
        };
        for job in claimed_jobs {
            if token.is_cancelled() {
                break;
            }
            let job_tag = job_tag(job);
            if job.conversation_key.is_official() {
                aster_forge_logging::warn!(
                    job_tag,
                    channel = ChannelKind::QqOfficial.as_str(),
                    status = "blocked",
                    "reminder delivery skipped"
                );
                report.failed = report.failed.saturating_add(1);
                continue;
            }
            let channel_kind = tokio::select! {biased;
                ()=token.cancelled()=>break,
                kind=self.resolve_channel_kind(&job.conversation_key)=>kind,
            };
            let Some(outbound) = self.channels.get(&channel_kind) else {
                aster_forge_logging::warn!(
                    job_tag,
                    status = "no_adapter",
                    channel = channel_kind.as_str(),
                    "reminder delivery skipped: no outbound adapter registered"
                );
                report.failed = report.failed.saturating_add(1);
                continue;
            };
            let msg = OutboundMessage {
                conversation_key: job.conversation_key.clone(),
                reply_to_message_id: None,
                blocks: vec![ContentBlock::Text {
                    text: format!("[Reminder] {}", job.payload_text),
                }],
            };
            if token.is_cancelled() {
                break;
            }
            let result = tokio::select! {biased;
                result=outbound.send_with_receipt(&msg,Some(&cancel))=>result,
                ()=token.cancelled()=> {
                    // The in-flight message may already have reached the channel.
                    aster_forge_logging::warn!(job_tag, channel = channel_kind.as_str(), status = "interrupted", "reminder delivery unconfirmed");
                    report.failed = report.failed.saturating_add(1);
                    break;
                },
            };
            match result {
                Ok(receipt) if receipt.is_fully_delivered() => {
                    report.delivered = report.delivered.saturating_add(1);
                }
                Ok(receipt) => {
                    aster_forge_logging::warn!(
                        job_tag,
                        channel = channel_kind.as_str(),
                        status = receipt.status.as_str(),
                        "reminder delivery unconfirmed"
                    );
                    report.failed = report.failed.saturating_add(1);
                }
                Err(err) => {
                    // Redacted warning: never logs raw payload_text or raw conversation identifiers.
                    aster_forge_logging::warn!(
                        job_tag,
                        status = "error",
                        channel = channel_kind.as_str(),
                        error_kind = err.kind().as_str(),
                        "reminder outbound delivery failed"
                    );
                    report.failed = report.failed.saturating_add(1);
                }
            }
        }
        report.unsent = report
            .claimed
            .saturating_sub(report.delivered)
            .saturating_sub(report.failed);
        if report.unsent > 0 {
            let unsent_job_tags: Vec<_> = claimed_jobs
                .iter()
                .skip(report.claimed.saturating_sub(report.unsent))
                .take(DEFAULT_REMINDER_BATCH_LIMIT)
                .map(job_tag)
                .collect();
            aster_forge_logging::warn!(
                unsent_job_tags = ?unsent_job_tags,
                unsent = report.unsent,
                status = "shutdown",
                "reminder batch interrupted"
            );
        }
        report
    }

    /// Spawns the periodic background loop driven by `root_cancel` so shutdown stops and joins cleanly.
    #[must_use]
    pub fn spawn(self: Arc<Self>, root_cancel: CancellationToken) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(self.poll_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    () = root_cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        if root_cancel.is_cancelled() {
                            break;
                        }
                        self.tick_with_cancel(&root_cancel).await;
                    }
                }
            }
        })
    }

    async fn resolve_channel_kind(&self, key: &ConversationKey) -> ChannelKind {
        if let Some(conv_repo) = &self.conversations
            && let Ok(Some(record)) = conv_repo.get(key).await
        {
            return record.channel_kind;
        }
        infer_channel_kind(key)
    }
}

fn job_tag(job: &ScheduledJob) -> u64 {
    let mut hasher = DefaultHasher::new();
    job.id.hash(&mut hasher);
    hasher.finish()
}

fn infer_channel_kind(key: &ConversationKey) -> ChannelKind {
    let raw = key.as_str();
    if let Some((prefix, _)) = raw.split_once(':') {
        if prefix.eq_ignore_ascii_case("local") {
            return ChannelKind::Local;
        }
        if prefix.eq_ignore_ascii_case("feishu") {
            return ChannelKind::Feishu;
        }
    }
    ChannelKind::QqPrivate
}

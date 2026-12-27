use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use aster_forge_logging::test_support::CapturedLogs;
use solen_core::channel::{ChannelKind, ConversationKey};
use solen_core::error::SolenError;
use solen_core::ports::{
    BoxFuture, CancelTokenPort, ChannelOutboundPort, DeliveryStatus, NewScheduledJob,
    OutboundDeliveryReceipt, OutboundMessage, ReminderStorePort, ScheduleKind,
};
use tokio_util::sync::CancellationToken;

use super::{InMemoryReminderStore, VirtualClock};
use crate::ReminderDispatcher;

const PRIVATE: &str = "private-payload";
const KEY: &str = "feishu:private-session";

struct Outbound {
    calls: AtomicUsize,
    status: Option<DeliveryStatus>,
    interrupt: Option<CancellationToken>,
}

impl ChannelOutboundPort for Outbound {
    fn channel_kind(&self) -> ChannelKind {
        ChannelKind::Feishu
    }
    fn send<'a>(
        &'a self,
        _: &'a OutboundMessage,
    ) -> BoxFuture<'a, Result<Option<String>, SolenError>> {
        panic!("expected receipt path")
    }
    fn send_with_receipt<'a>(
        &'a self,
        _: &'a OutboundMessage,
        _: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<OutboundDeliveryReceipt, SolenError>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some(token) = &self.interrupt {
                token.cancel();
                return std::future::pending().await;
            }
            let status = self.status.ok_or_else(|| SolenError::Permanent {
                component: "fixture",
                detail: format!("{PRIVATE} {KEY}"),
            })?;
            Ok(OutboundDeliveryReceipt {
                status,
                primary_message_id: None,
                message_ids: vec![],
                delivered_text: PRIVATE.to_owned(),
            })
        })
    }
}

async fn run_case(
    status: Option<DeliveryStatus>,
    interrupt: Option<CancellationToken>,
) -> (crate::ReminderTickReport, CapturedLogs) {
    let token = interrupt.clone().unwrap_or_default();
    let count = if interrupt.is_some() { 3 } else { 1 };
    let store = Arc::new(InMemoryReminderStore::default());
    let outbound = Arc::new(Outbound {
        calls: AtomicUsize::new(0),
        status,
        interrupt,
    });
    for i in 0..count {
        store
            .create_job(&NewScheduledJob {
                id: format!("private-job-{i}"),
                conversation_key: ConversationKey::parse(KEY).expect("session"),
                created_by: "owner".into(),
                schedule_kind: ScheduleKind::Once,
                cron_expr: None,
                next_run_at: 100,
                payload_text: PRIVATE.into(),
                now_unix: 90,
            })
            .await
            .expect("seed");
    }
    let dispatcher = ReminderDispatcher::new(
        store,
        BTreeMap::from([(
            ChannelKind::Feishu,
            outbound.clone() as Arc<dyn ChannelOutboundPort>,
        )]),
        None,
        Arc::new(VirtualClock::new(101)),
        Duration::from_secs(1),
    );
    let logs = CapturedLogs::new();
    let report = logs
        .capture_future(dispatcher.tick_with_cancel(&token))
        .await;
    assert_eq!(dispatcher.tick_once().await.claimed, 0);
    assert_eq!(outbound.calls.load(Ordering::SeqCst), 1);
    for secret in [PRIVATE, KEY, "private-job"] {
        assert!(!logs.text().contains(secret));
    }
    (report, logs)
}

#[tokio::test]
async fn one_shot_receipts_are_distinguishable_and_redacted() {
    let (report, logs) = run_case(Some(DeliveryStatus::Delivered), None).await;
    assert_eq!((report.delivered, report.failed, report.unsent), (1, 0, 0));
    assert!(logs.events().is_empty());
    for (status, expected) in [
        (Some(DeliveryStatus::PartialDelivered), "partial_delivered"),
        (Some(DeliveryStatus::Uncertain), "uncertain"),
        (None, "error"),
    ] {
        let (report, logs) = run_case(status, None).await;
        assert_eq!((report.delivered, report.failed, report.unsent), (0, 1, 0));
        let events = logs.events();
        assert_eq!(events.len(), 1);
        let event = events.first().expect("warning");
        assert_eq!(event.field("status"), Some(expected));
        assert_eq!(event.field("channel"), Some(ChannelKind::Feishu.as_str()));
        assert!(event.field("job_tag").is_some());
    }
}

#[tokio::test]
async fn shutdown_distinguishes_in_flight_from_unattempted_jobs() {
    let (report, logs) = run_case(None, Some(CancellationToken::new())).await;
    assert_eq!((report.claimed, report.failed, report.unsent), (3, 1, 2));
    let events = logs.events();
    assert_eq!(events.len(), 2);
    assert_eq!(
        events.first().expect("in flight").field("status"),
        Some("interrupted")
    );
    assert_eq!(events.last().expect("shutdown").field("unsent"), Some("2"));
}

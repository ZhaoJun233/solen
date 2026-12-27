//! Stage S2 R2 end-to-end regressions (continued): B11 and §二-4 metrics wiring.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use aster_forge_crypto::MasterKey;
use aster_forge_utils::time::TimeSource;
use solen_core::channel::ChannelKind;
use solen_core::error::SolenError;
use solen_core::ports::{
    BoxFuture, BudgetWindowQuery, CancelTokenPort, ChannelOutboundPort, DeliveryStatus,
    OutboundDeliveryReceipt, OutboundMessage, TokenBudgetPort,
};
use solen_engine::TurnOutcome;
use solen_server::prepare_server_with_storage_options;
use solen_storage::{MasterKeySource, StorageOpenOptions};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::support::{VirtualClock, budget_config};
use super::{
    ChatVisibility, ContentBlock, ConversationKey, FailingLlm, InboundMessage, build_supervisor,
    close_storage, send_local_turn, server_config, stop_server,
};

pub(super) fn local_inbound(scope: &str, event_id: &str) -> InboundMessage {
    InboundMessage {
        channel: ChannelKind::Local,
        conversation_key: ConversationKey::parse(scope).expect("local key"),
        event_id: event_id.to_owned(),
        platform_msg_id: Some(format!("pmid-{event_id}")),
        sender_id: "owner-10001".to_owned(),
        sender_name: "Owner".to_owned(),
        visibility: ChatVisibility::Direct,
        mentions_bot: true,
        blocks: vec![ContentBlock::Text {
            text: "synthetic-resilience-body-10001".to_owned(),
        }],
        model_alias: Some("default".to_owned()),
    }
}

// ---------------------------------------------------------------------------
// B11: safe error fallback requires confirmed full delivery
// ---------------------------------------------------------------------------

struct ReceiptChannel {
    status: DeliveryStatus,
    attempts: AtomicUsize,
}

impl ChannelOutboundPort for ReceiptChannel {
    fn channel_kind(&self) -> ChannelKind {
        ChannelKind::Local
    }

    fn send<'a>(
        &'a self,
        _message: &'a OutboundMessage,
    ) -> BoxFuture<'a, Result<Option<String>, SolenError>> {
        Box::pin(async { Ok(None) })
    }

    fn send_with_receipt<'a>(
        &'a self,
        _message: &'a OutboundMessage,
        _cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<OutboundDeliveryReceipt, SolenError>> {
        Box::pin(async move {
            self.attempts.fetch_add(1, Ordering::AcqRel);
            let delivered_text = match self.status {
                DeliveryStatus::Delivered => "safe fallback [trace: tr-000001]".to_owned(),
                DeliveryStatus::PartialDelivered => "safe fallback".to_owned(),
                DeliveryStatus::Uncertain => String::new(),
            };
            Ok(OutboundDeliveryReceipt {
                status: self.status,
                primary_message_id: None,
                message_ids: Vec::new(),
                delivered_text,
            })
        })
    }
}

#[tokio::test]
async fn ordinary_receipt_counts_survive_dropped_waiters() {
    let statuses = [
        DeliveryStatus::Delivered,
        DeliveryStatus::PartialDelivered,
        DeliveryStatus::Uncertain,
    ];
    for status in statuses {
        let tmp = TempDir::new().expect("tempdir");
        let channel = Arc::new(ReceiptChannel {
            status,
            attempts: AtomicUsize::new(0),
        });
        let (supervisor, storage) = build_supervisor(
            tmp.path(),
            Arc::new(super::PanicOnceLlm {
                panic_once: false.into(),
            }),
            Arc::clone(&channel) as Arc<dyn ChannelOutboundPort>,
        )
        .await;
        drop(
            supervisor
                .submit(local_inbound("local:counts", "event-1"), None, None)
                .await
                .expect("submit"),
        );
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while supervisor.ordinary_delivery_count(status) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("delivery counted");
        for bucket in statuses {
            assert_eq!(
                supervisor.ordinary_delivery_count(bucket),
                u64::from(bucket == status)
            );
        }
        assert_eq!(channel.attempts.load(Ordering::Acquire), 1);
        assert_eq!(supervisor.safe_error_delivery_failure_count(), 0);
        close_storage(supervisor, storage).await;
    }
}

#[tokio::test]
async fn b11_incomplete_receipts_never_report_replied_safe_error() {
    for (status, expect_failures) in [
        (DeliveryStatus::Delivered, 0_u64),
        (DeliveryStatus::PartialDelivered, 1_u64),
        (DeliveryStatus::Uncertain, 1_u64),
    ] {
        let tmp = TempDir::new().expect("tempdir");
        let channel = Arc::new(ReceiptChannel {
            status,
            attempts: AtomicUsize::new(0),
        });
        let (supervisor, storage) = build_supervisor(
            tmp.path(),
            Arc::new(FailingLlm),
            Arc::clone(&channel) as Arc<dyn ChannelOutboundPort>,
        )
        .await;
        let outcome = supervisor
            .handle_message(
                local_inbound("local:receipt-e2e", "receipt-e2e-1"),
                None,
                None,
            )
            .await
            .expect("turn completes with explicit delivery outcome");
        match outcome {
            TurnOutcome::RepliedSafeError { trace_id, .. } => {
                assert_eq!(status, DeliveryStatus::Delivered);
                assert!(trace_id.starts_with("tr-"));
            }
            TurnOutcome::SafeErrorDeliveryIncomplete {
                trace_id,
                status: reported,
            } => {
                assert_ne!(status, DeliveryStatus::Delivered);
                assert_eq!(reported, status);
                assert!(trace_id.starts_with("tr-"));
            }
            TurnOutcome::Replied { .. }
            | TurnOutcome::Duplicate
            | TurnOutcome::Suppressed(_)
            | TurnOutcome::DroppedBackpressure
            | TurnOutcome::SafeErrorDeliveryFailed { .. }
            | TurnOutcome::Cancelled => {
                panic!("unexpected outcome for {status:?}: delivery mismatch")
            }
        }
        assert_eq!(channel.attempts.load(Ordering::Acquire), 1);
        assert_eq!(
            supervisor.safe_error_delivery_failure_count(),
            expect_failures
        );
        close_storage(supervisor, storage).await;
    }
}

// ---------------------------------------------------------------------------
// §二-4: budget rejection increments the server /metrics counter end-to-end
// ---------------------------------------------------------------------------

async fn http_get(addr: SocketAddr, path: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect listener");
    let request = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write HTTP request");
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .await
        .expect("read HTTP response");
    String::from_utf8(response).expect("utf-8 HTTP response")
}

#[tokio::test]
async fn budget_rejection_increments_server_metrics_counter() {
    let calls = Arc::new(AtomicUsize::new(0));
    let (mock_addr, mock_server) = super::support::spawn_usage_llm(Arc::clone(&calls)).await;
    let tmp = TempDir::new().expect("tempdir");
    let clock = Arc::new(VirtualClock::new(1_798_000_000));
    let mut config = server_config(tmp.path(), mock_addr, budget_config(1, 64));
    config.server.metrics_require_auth = false;
    let server = prepare_server_with_storage_options(
        &config,
        Arc::clone(&clock) as Arc<dyn TimeSource>,
        StorageOpenOptions {
            master_key: MasterKeySource::Explicit(
                MasterKey::new(super::support::MASTER_KEY).expect("key"),
            ),
            ..StorageOpenOptions::default()
        },
    )
    .await
    .expect("prepare solend");
    let addr = server.local_addr();
    let engine = server.engine().clone();
    let local = server.local_channel().clone();
    let storage = server.storage().clone();
    let shutdown = server.shutdown_token();
    let handle = tokio::spawn(async move { server.run().await });

    let outcome = send_local_turn(&engine, &local, "metrics-budget-turn").await;
    assert!(
        matches!(outcome, TurnOutcome::RepliedSafeError { .. }),
        "daily limit 1 must reject the attempt, got {outcome:?}"
    );
    assert_eq!(calls.load(Ordering::Acquire), 0);
    let metrics = http_get(addr, "/metrics").await;
    assert!(
        metrics.starts_with("HTTP/1.1 200 OK"),
        "unexpected metrics response: {metrics}"
    );
    assert!(
        metrics.contains(r#"solen_budget_rejections_total{reason="budget_exhausted"} 1"#),
        "budget rejection counter must increment: {metrics}"
    );
    assert_eq!(
        storage
            .window_snapshot(&BudgetWindowQuery {
                window_utc_day: clock.utc_day(),
                daily_limit_tokens: 1,
            })
            .await
            .expect("snapshot")
            .used_tokens,
        0
    );
    stop_server(shutdown, handle).await;
    mock_server.abort();
}

//! Verify shutdown with an actual Axum HTTP listener and a blocked callback commit.
#![forbid(unsafe_code)]
use aster_forge_metrics::MetricsProvider;
use aster_forge_utils::time::SystemClock;
use solen_control::{ControlPlaneState, build_router};
use solen_core::{
    channel::ChannelKind,
    error::SolenError,
    ports::{
        BoxFuture, WebhookHeaderSpec, WebhookHttpStatus, WebhookIngressPort, WebhookRequest,
        WebhookResponse,
    },
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;
use tokio::sync::Notify;

#[derive(Default)]
struct Callback {
    started: Notify,
    release: Notify,
    committed: AtomicBool,
}
impl WebhookIngressPort for Callback {
    fn channel_kind(&self) -> ChannelKind {
        ChannelKind::Feishu
    }
    fn mount_path(&self) -> &'static str {
        "/custom/callback"
    }
    fn max_body_bytes(&self) -> usize {
        64
    }
    fn request_deadline_ms(&self) -> u64 {
        500
    }
    fn header_spec(&self) -> WebhookHeaderSpec {
        WebhookHeaderSpec {
            signature: "x-test-signature",
            timestamp: "x-test-time",
            nonce: None,
            auxiliary: None,
        }
    }
    fn handle_webhook<'a>(
        &'a self,
        request: WebhookRequest<'a>,
    ) -> BoxFuture<'a, Result<WebhookResponse, SolenError>> {
        Box::pin(async move {
            assert_eq!(request.body, b"{  }");
            assert_eq!(request.signature, Some("synthetic"));
            self.started.notify_one();
            self.release.notified().await;
            self.committed.store(true, Ordering::Release);
            Ok(WebhookResponse {
                status: WebhookHttpStatus::Ok,
                body: "{}".into(),
            })
        })
    }
}
#[tokio::test]
async fn webhook_http_deadline_detaches_commit_and_shutdown_joins_it() {
    let adapter = Arc::new(Callback::default());
    let state = ControlPlaneState::new("test", Arc::new(SystemClock))
        .with_webhook(adapter.clone())
        .expect("registration");
    let metrics = MetricsProvider::builder()
        .with_prometheus()
        .expect("metrics")
        .build()
        .expect("provider");
    let router = build_router(state.clone(), metrics);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listen");
    let base = format!("http://{}", listener.local_addr().expect("address"));
    let stop = tokio_util::sync::CancellationToken::new();
    let shutdown = stop.clone();
    let server = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(shutdown.cancelled_owned())
            .await
    });
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("client");
    assert_eq!(
        client
            .post(format!("{base}/channels/feishu/webhook"))
            .send()
            .await
            .expect("disabled")
            .status(),
        404
    );
    let url = format!("{base}/custom/callback");
    let response = client
        .post(&url)
        .header("x-test-signature", "synthetic")
        .body("{  }")
        .send()
        .await
        .expect("deadline");
    assert_eq!(response.status(), 503);
    assert!(
        response
            .text()
            .await
            .expect("body")
            .contains("request_timeout")
    );
    tokio::time::timeout(Duration::from_secs(1), adapter.started.notified())
        .await
        .expect("entered");
    let drain = state.drain_channel_ingress();
    tokio::pin!(drain);
    assert!(futures_util::poll!(&mut drain).is_pending());
    assert_eq!(
        client
            .get(format!("{base}/readyz"))
            .send()
            .await
            .expect("ready")
            .status(),
        503
    );
    assert!(
        client
            .post(url)
            .send()
            .await
            .expect("shutting down")
            .text()
            .await
            .expect("body")
            .contains("service_shutting_down")
    );
    stop.cancel();
    server.await.expect("join").expect("serve");
    assert!(!adapter.committed.load(Ordering::Acquire));
    adapter.release.notify_one();
    drain.await;
    assert!(adapter.committed.load(Ordering::Acquire));
}

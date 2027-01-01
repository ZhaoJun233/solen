//! Only confirmed chunks belong to the visible transcript, even when a later action is ambiguous.

use std::sync::atomic::Ordering;
use std::time::Duration;

use serde_json::json;
use solen_core::channel::ChannelKind;
use solen_core::content::ContentBlock;
use solen_core::error::SolenError;
use solen_core::ports::{
    BoxFuture, CancelTokenPort, ChannelOutboundPort, DeliveryStatus, OutboundDeliveryReceipt,
    OutboundMessage,
};

use super::OneBotV11Channel;
use super::protocol::{
    OneBotApiResponse, encode_outbound_segments, json_scalar_to_string, resolve_outbound_target,
};
use crate::chunking::{
    ONEBOT_MAX_REPLY_BUBBLES, OutboundPiece, split_markdown_safe, split_natural_paragraphs,
};

/// Delay between consecutive confirmed natural-paragraph bubbles in `OneBot` group replies.
pub(crate) const ONEBOT_BUBBLE_DELAY_MS: u64 = 650;

enum BubbleWait {
    Ready,
    Cancelled,
}

async fn wait_for_next_bubble(cancel: Option<&dyn CancelTokenPort>) -> BubbleWait {
    let delay = Duration::from_millis(ONEBOT_BUBBLE_DELAY_MS);
    let Some(token) = cancel else {
        tokio::time::sleep(delay).await;
        return BubbleWait::Ready;
    };
    if token.is_cancelled() {
        return BubbleWait::Cancelled;
    }
    tokio::select! {
        biased;
        () = token.cancelled() => BubbleWait::Cancelled,
        () = tokio::time::sleep(delay) => if token.is_cancelled() { BubbleWait::Cancelled } else { BubbleWait::Ready },
    }
}

pub(super) enum OneBotWsActionReply {
    Confirmed(OneBotApiResponse),
    DefiniteFailure(SolenError),
    Uncertain(SolenError),
}

pub(super) enum ActionFailure {
    CancelledBeforeSend,
    DefiniteFailure(SolenError),
    Uncertain(SolenError),
}

impl ActionFailure {
    pub(super) fn cancelled_in_flight() -> Self {
        Self::Uncertain(SolenError::Cancelled {
            component: "channels",
        })
    }

    pub(super) fn into_error(self) -> SolenError {
        match self {
            Self::CancelledBeforeSend => SolenError::Cancelled {
                component: "channels",
            },
            Self::DefiniteFailure(error) | Self::Uncertain(error) => error,
        }
    }
}

impl OneBotV11Channel {
    async fn deliver_with_receipt(
        &self,
        message: &OutboundMessage,
        cancel: Option<&dyn CancelTokenPort>,
        on_confirmed: &mut (dyn FnMut() + Send),
    ) -> Result<OutboundDeliveryReceipt, SolenError> {
        let (action, id_field, target_id) = resolve_outbound_target(&message.conversation_key)?;
        let rendered = render_outbound_text(&message.blocks);
        let mut receipt = OutboundDeliveryReceipt {
            status: DeliveryStatus::Delivered,
            primary_message_id: None,
            message_ids: Vec::new(),
            delivered_text: String::new(),
        };
        if rendered.trim().is_empty() {
            return Ok(receipt);
        }
        let pieces = if self.config.split_paragraphs
            && action == "send_group_msg"
            && message.reply_to_message_id.is_some()
        {
            split_natural_paragraphs(
                &rendered,
                ONEBOT_MAX_REPLY_BUBBLES,
                self.config.max_outbound_chars,
            )
        } else {
            split_markdown_safe(&rendered, self.config.max_outbound_chars)
                .into_iter()
                .map(|text| OutboundPiece {
                    text,
                    is_new_paragraph: false,
                })
                .collect()
        };
        let mut confirmed_chunks = 0_usize;
        for (idx, piece) in pieces.into_iter().enumerate() {
            if piece.is_new_paragraph
                && confirmed_chunks > 0
                && matches!(wait_for_next_bubble(cancel).await, BubbleWait::Cancelled)
            {
                receipt.status = DeliveryStatus::PartialDelivered;
                break;
            }
            let reply = if idx == 0 {
                message.reply_to_message_id.as_deref()
            } else {
                None
            };
            let params = json!({ (id_field): target_id, "message": encode_outbound_segments(reply, &piece.text) });
            match self.call_action_classified(action, params, cancel).await {
                Ok(data) => {
                    on_confirmed();
                    if piece.is_new_paragraph && confirmed_chunks > 0 {
                        receipt.delivered_text.push_str("\n\n");
                    }
                    confirmed_chunks = confirmed_chunks.saturating_add(1);
                    self.metrics.messages_out.fetch_add(1, Ordering::AcqRel);
                    receipt.delivered_text.push_str(&piece.text);
                    if let Some(id) = data
                        .get("message_id")
                        .and_then(json_scalar_to_string)
                        .filter(|id| !id.trim().is_empty())
                    {
                        receipt.primary_message_id.get_or_insert_with(|| id.clone());
                        receipt.message_ids.push(id);
                    }
                }
                Err(ActionFailure::Uncertain(_)) => {
                    receipt.status = DeliveryStatus::Uncertain;
                    break;
                }
                Err(
                    failure @ (ActionFailure::CancelledBeforeSend
                    | ActionFailure::DefiniteFailure(_)),
                ) => {
                    if confirmed_chunks == 0 {
                        return Err(failure.into_error());
                    }
                    receipt.status = DeliveryStatus::PartialDelivered;
                    break;
                }
            }
        }
        Ok(receipt)
    }
}

impl ChannelOutboundPort for OneBotV11Channel {
    fn channel_kind(&self) -> ChannelKind {
        ChannelKind::QqPrivate
    }

    fn send_with_receipt<'a>(
        &'a self,
        message: &'a OutboundMessage,
        cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<OutboundDeliveryReceipt, SolenError>> {
        Box::pin(async move { self.deliver_with_receipt(message, cancel, &mut || {}).await })
    }

    fn send_with_confirmations<'a>(
        &'a self,
        message: &'a OutboundMessage,
        cancel: Option<&'a dyn CancelTokenPort>,
        on_confirmed: &'a mut (dyn FnMut() + Send),
    ) -> BoxFuture<'a, Result<OutboundDeliveryReceipt, SolenError>> {
        Box::pin(self.deliver_with_receipt(message, cancel, on_confirmed))
    }

    fn send<'a>(
        &'a self,
        message: &'a OutboundMessage,
    ) -> BoxFuture<'a, Result<Option<String>, SolenError>> {
        Box::pin(async move {
            let receipt = self.deliver_with_receipt(message, None, &mut || {}).await?;
            if !receipt.is_fully_delivered() {
                return Err(SolenError::Permanent {
                    component: "channels",
                    detail: format!(
                        "onebot outbound delivery incomplete ({})",
                        receipt.status.as_str()
                    ),
                });
            }
            Ok(receipt.primary_message_id)
        })
    }
}

fn render_outbound_text(blocks: &[ContentBlock]) -> String {
    let mut parts = Vec::with_capacity(blocks.len());
    for block in blocks {
        match block {
            ContentBlock::Text { text } => {
                if !text.is_empty() {
                    parts.push(text.clone());
                }
            }
            ContentBlock::QuoteRef {
                quoted_message_id,
                preview,
            } => {
                if let Some(p) = preview {
                    parts.push(format!("[quote:{quoted_message_id}] {p}"));
                }
            }
            ContentBlock::ImageRef { .. } | ContentBlock::Image { .. } => {
                parts.push("[image]".to_owned());
            }
        }
    }
    parts.join("\n")
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, Weak};
    use std::time::Duration;

    use aster_forge_utils::time::SystemClock;
    use axum::{Json, Router, routing::post};
    use http::StatusCode;
    use serde_json::{Value, json};
    use solen_core::channel::ConversationKey;
    use solen_core::config::OneBotV11Config;
    use solen_core::content::ContentBlock;
    use solen_core::error::SolenError;
    use solen_core::ports::{
        BoxFuture, CancelTokenPort, ChannelOutboundPort as _, DeliveryStatus,
        OutboundDeliveryReceipt, OutboundMessage, SecretStore, SecretValue, WsFrameSender,
    };
    use tokio::net::TcpListener;
    use tokio_util::sync::CancellationToken;

    use super::super::{OneBotChannelDeps, OneBotV11Channel};
    use crate::chunking::split_markdown_safe;

    #[path = "paragraphs.rs"]
    mod paragraphs;

    #[derive(Clone, Copy)]
    enum SplitMode {
        Disabled,
        Natural,
    }

    fn channel_with_split(url: Option<String>, split_mode: SplitMode) -> OneBotV11Channel {
        OneBotV11Channel::new(
            OneBotV11Config {
                http_api_url: url,
                max_outbound_chars: 100,
                http_timeout_ms: 5000,
                split_paragraphs: matches!(split_mode, SplitMode::Natural),
                ..OneBotV11Config::default()
            },
            OneBotChannelDeps {
                time_source: Arc::new(SystemClock),
                secret_store: None,
                inbound_sink: None,
                image_fetcher: None,
            },
        )
        .expect("channel")
    }

    fn channel(url: Option<String>) -> OneBotV11Channel {
        channel_with_split(url, SplitMode::Disabled)
    }

    fn message(text: &str) -> OutboundMessage {
        OutboundMessage {
            conversation_key: ConversationKey::parse("group:10001").expect("key"),
            reply_to_message_id: Some("quoted".into()),
            blocks: vec![ContentBlock::Text {
                text: text.to_owned(),
            }],
        }
    }

    #[derive(Default)]
    struct Cancel(CancellationToken);
    impl CancelTokenPort for Cancel {
        fn is_cancelled(&self) -> bool {
            self.0.is_cancelled()
        }
        fn cancelled(&self) -> BoxFuture<'_, ()> {
            Box::pin(self.0.cancelled())
        }
        fn cancel_probe(&self) -> Arc<dyn Fn() -> bool + Send + Sync> {
            let token = self.0.clone();
            Arc::new(move || token.is_cancelled())
        }
    }

    #[derive(Clone, Copy)]
    enum Wire {
        Http,
        Ws,
    }

    #[derive(Clone, Copy)]
    enum Reply {
        Ok,
        NoId,
        Failed,
        Async,
        Invalid,
        Malformed,
        Http(StatusCode),
        Disconnect,
        Full,
        Cancel,
        ConfirmAndCancel,
        Silent,
    }

    impl Reply {
        fn envelope(self, n: usize) -> Value {
            match self {
                Self::Ok | Self::ConfirmAndCancel | Self::Http(_) => {
                    let id = if n == 2 { json!("second") } else { json!(n) };
                    json!({"status":"ok","retcode":0,"data":{"message_id":id}})
                }
                Self::NoId => json!({"status":"ok","retcode":0}),
                Self::Failed => json!({"status":"failed","retcode":100}),
                Self::Async => json!({"status":"async","retcode":1}),
                Self::Invalid => json!({"status":"failed","retcode":1}),
                Self::Malformed => json!({"retcode":0}),
                Self::Disconnect | Self::Full | Self::Cancel | Self::Silent => Value::Null,
            }
        }
    }

    struct Script {
        requests: Mutex<Vec<Value>>,
        replies: Mutex<VecDeque<Reply>>,
        cancel: Cancel,
    }

    impl Script {
        fn next(&self, params: Value) -> (Reply, usize) {
            let mut requests = self.requests.lock().expect("requests");
            requests.push(params);
            let reply = self
                .replies
                .lock()
                .expect("replies")
                .pop_front()
                .expect("unexpected resend");
            (reply, requests.len())
        }
    }

    struct WsSender(Weak<OneBotV11Channel>, Arc<Script>);
    impl WsFrameSender for WsSender {
        fn send_text(&self, raw: String) -> Result<(), SolenError> {
            let channel = self.0.upgrade().expect("channel alive");
            let frame: Value = serde_json::from_str(&raw).expect("frame");
            assert!(matches!(
                frame.get("action").and_then(Value::as_str),
                Some("send_group_msg" | "send_private_msg")
            ));
            let (reply, n) = self.1.next(frame.get("params").expect("params").clone());
            match reply {
                Reply::Disconnect => channel.unregister_ws_connection(1),
                Reply::Full => {
                    return Err(SolenError::Transient {
                        component: "channels",
                        detail: "full".into(),
                    });
                }
                Reply::Cancel => self.1.cancel.0.cancel(),
                Reply::Silent => {}
                Reply::Ok
                | Reply::NoId
                | Reply::Failed
                | Reply::Async
                | Reply::Invalid
                | Reply::Malformed
                | Reply::ConfirmAndCancel
                | Reply::Http(_) => {
                    let mut body = reply.envelope(n);
                    body.as_object_mut()
                        .expect("envelope")
                        .insert("echo".into(), frame.get("echo").expect("echo").clone());
                    let (alive, event) = channel.route_inbound(1, &body.to_string())?;
                    assert!(event.is_none());
                    assert_eq!(alive, !matches!(reply, Reply::Invalid | Reply::Malformed));
                    if matches!(reply, Reply::ConfirmAndCancel) {
                        self.1.cancel.0.cancel();
                    }
                }
            }
            Ok(())
        }
        fn close(&self) {}
    }

    struct Fixture {
        channel: Arc<OneBotV11Channel>,
        script: Arc<Script>,
        server: Option<tokio::task::JoinHandle<()>>,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            if let Some(server) = &self.server {
                server.abort();
            }
        }
    }

    impl Fixture {
        async fn new(wire: Wire, replies: &[Reply]) -> Self {
            Self::new_with_split(wire, replies, SplitMode::Disabled).await
        }

        async fn new_with_split(wire: Wire, replies: &[Reply], split_mode: SplitMode) -> Self {
            let script = Arc::new(Script {
                requests: Mutex::default(),
                replies: Mutex::new(replies.iter().copied().collect()),
                cancel: Cancel::default(),
            });
            match wire {
                Wire::Ws => {
                    let channel = Arc::new(channel_with_split(None, split_mode));
                    let sender = WsSender(Arc::downgrade(&channel), script.clone());
                    assert_eq!(channel.register_ws_connection(Arc::new(sender)), 1);
                    Self {
                        channel,
                        script,
                        server: None,
                    }
                }
                Wire::Http => {
                    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                        .await
                        .expect("bind");
                    let url = format!("http://{}", listener.local_addr().expect("address"));
                    let handler = |state: Arc<Script>| {
                        post(move |Json(params): Json<Value>| async move {
                            let (reply, n) = state.next(params);
                            let status = if let Reply::Http(status) = reply {
                                status
                            } else {
                                StatusCode::OK
                            };
                            if matches!(reply, Reply::Silent | Reply::Cancel) {
                                if matches!(reply, Reply::Cancel) {
                                    state.cancel.0.cancel();
                                }
                                std::future::pending::<()>().await;
                            }
                            (
                                status,
                                [("location", "/send_group_msg")],
                                Json(reply.envelope(n)),
                            )
                        })
                    };
                    let app = Router::new()
                        .route("/send_group_msg", handler(script.clone()))
                        .route("/send_private_msg", handler(script.clone()));
                    let server = tokio::spawn(async move {
                        axum::serve(listener, app).await.expect("serve");
                    });
                    Self {
                        channel: Arc::new(channel_with_split(Some(url), split_mode)),
                        script,
                        server: Some(server),
                    }
                }
            }
        }

        async fn send(&self, text: &str) -> Result<OutboundDeliveryReceipt, SolenError> {
            let result = self
                .channel
                .send_with_receipt(&message(text), Some(&self.script.cancel))
                .await;
            self.assert_drained();
            result
        }

        fn assert_drained(&self) {
            assert!(self.script.replies.lock().expect("replies").is_empty());
            assert!(
                self.channel
                    .pending_actions
                    .lock()
                    .expect("pending")
                    .is_empty()
            );
        }

        fn assert_wire(&self, chunks: &[String], confirmed: usize) {
            let requests = self.script.requests.lock().expect("requests");
            assert_eq!(requests.len(), chunks.len());
            assert_eq!(
                self.channel.metrics_snapshot().messages_out,
                u64::try_from(confirmed).expect("count")
            );
            for (i, (params, chunk)) in requests.iter().zip(chunks).enumerate() {
                assert_eq!(params.get("group_id"), Some(&json!(10001)));
                let segments = params
                    .get("message")
                    .and_then(Value::as_array)
                    .expect("segments");
                assert_eq!(segments.len(), if i == 0 { 2 } else { 1 });
                if i == 0 {
                    assert_eq!(
                        segments.first(),
                        Some(&json!({"type":"reply","data":{"id":"quoted"}}))
                    );
                }
                assert_eq!(
                    segments.last(),
                    Some(&json!({"type":"text","data":{"text":chunk}}))
                );
            }
        }
    }

    #[tokio::test]
    async fn receipts_track_all_confirmations_first_valid_id_and_first_quote_only() {
        let text = "x".repeat(250);
        let chunks = split_markdown_safe(&text, 100);
        assert_eq!(
            chunks.iter().map(String::len).collect::<Vec<_>>(),
            [100, 100, 50]
        );
        for wire in [Wire::Http, Wire::Ws] {
            for (first, ids) in [
                (Reply::Ok, vec!["1", "second", "3"]),
                (Reply::NoId, vec!["second", "3"]),
            ] {
                let f = Fixture::new(wire, &[first, Reply::Ok, Reply::Ok]).await;
                let receipt = f.send(&text).await.expect("receipt");
                assert_eq!(receipt.status, DeliveryStatus::Delivered);
                assert_eq!(receipt.delivered_text, text);
                assert_eq!(receipt.primary_message_id.as_deref(), ids.first().copied());
                assert_eq!(receipt.message_ids, ids);
                f.assert_wire(&chunks, 3);
            }
        }
    }

    #[tokio::test]
    async fn explicit_rejections_keep_only_the_confirmed_prefix_even_without_ids() {
        let text = "x".repeat(250);
        for wire in [Wire::Http, Wire::Ws] {
            for n in 0..=2 {
                let mut replies = vec![Reply::Ok; n];
                replies.push(Reply::Failed);
                let f = Fixture::new(wire, &replies).await;
                let result = f.send(&text).await;
                if n == 0 {
                    assert!(matches!(result, Err(SolenError::Permanent { .. })));
                } else {
                    let receipt = result.expect("partial");
                    assert_eq!(receipt.status, DeliveryStatus::PartialDelivered);
                    assert_eq!(receipt.primary_message_id.as_deref(), Some("1"));
                    assert_eq!(receipt.message_ids.len(), n);
                    assert_eq!(receipt.delivered_text, "x".repeat(n.saturating_mul(100)));
                }
                let sent = split_markdown_safe(&text, 100)
                    .into_iter()
                    .take(replies.len())
                    .collect::<Vec<_>>();
                f.assert_wire(&sent, n);
            }
            let f = Fixture::new(wire, &[Reply::NoId, Reply::Failed]).await;
            let receipt = f.send(&text).await.expect("partial");
            assert_eq!(receipt.status, DeliveryStatus::PartialDelivered);
            assert_eq!(receipt.delivered_text, "x".repeat(100));
            assert!(receipt.message_ids.is_empty() && receipt.primary_message_id.is_none());
            assert_eq!(f.channel.metrics_snapshot().messages_out, 1);
        }
    }

    async fn check_uncertain(wire: Wire, reply: Reply) {
        for confirmed in [false, true] {
            let mut replies = Vec::new();
            if confirmed {
                replies.push(Reply::Ok);
            }
            replies.push(reply);
            let f = Fixture::new(wire, &replies).await;
            let receipt = f.send(&"x".repeat(250)).await.expect("uncertain");
            assert_eq!(receipt.status, DeliveryStatus::Uncertain);
            assert_eq!(
                receipt.delivered_text,
                if confirmed {
                    "x".repeat(100)
                } else {
                    String::new()
                }
            );
            assert_eq!(receipt.message_ids.len(), usize::from(confirmed));
            assert_eq!(
                receipt.primary_message_id.as_deref(),
                confirmed.then_some("1")
            );
            assert_eq!(
                f.channel.metrics_snapshot().messages_out,
                u64::from(confirmed)
            );
        }
    }

    #[tokio::test]
    async fn async_invalid_disconnect_and_in_flight_cancel_are_not_rejections() {
        for wire in [Wire::Http, Wire::Ws] {
            for reply in [
                Reply::Async,
                Reply::Invalid,
                Reply::Malformed,
                Reply::Cancel,
            ] {
                check_uncertain(wire, reply).await;
            }
        }
        check_uncertain(Wire::Ws, Reply::Disconnect).await;
        check_uncertain(Wire::Http, Reply::Http(StatusCode::BAD_GATEWAY)).await;
    }

    #[tokio::test]
    async fn http_rejects_non_success_even_if_envelope_claims_success() {
        for status in [
            StatusCode::TEMPORARY_REDIRECT,
            StatusCode::FORBIDDEN,
            StatusCode::TOO_MANY_REQUESTS,
        ] {
            let f = Fixture::new(Wire::Http, &[Reply::Http(status)]).await;
            let error = f.send("test").await.expect_err("rejection");
            assert_eq!(
                error.is_retryable(),
                status == StatusCode::TOO_MANY_REQUESTS
            );
            assert_eq!(f.channel.metrics_snapshot().messages_out, 0);
            let f = Fixture::new(Wire::Http, &[Reply::Ok, Reply::Http(status)]).await;
            let receipt = f.send(&"x".repeat(250)).await.expect("partial");
            assert_eq!(receipt.status, DeliveryStatus::PartialDelivered);
            assert_eq!(receipt.delivered_text, "x".repeat(100));
        }
    }

    #[tokio::test]
    async fn markdown_receipt_matches_actual_fence_closing_and_reopening() {
        let text = format!("```rust\n{}\n```", "x".repeat(240));
        let chunks = split_markdown_safe(&text, 100);
        assert_ne!(chunks.concat(), text);
        for wire in [Wire::Http, Wire::Ws] {
            let f = Fixture::new(wire, &vec![Reply::Ok; chunks.len()]).await;
            let receipt = f.send(&text).await.expect("delivered");
            assert_eq!(receipt.delivered_text, chunks.concat());
            f.assert_wire(&chunks, chunks.len());
        }
    }

    #[tokio::test]
    async fn legacy_send_never_retries_an_incomplete_receipt() {
        for wire in [Wire::Http, Wire::Ws] {
            for replies in [
                vec![Reply::Ok, Reply::Failed],
                vec![Reply::Async],
                vec![Reply::Ok, Reply::Invalid],
            ] {
                let f = Fixture::new(wire, &replies).await;
                let err = f
                    .channel
                    .send(&message(&"x".repeat(250)))
                    .await
                    .expect_err("incomplete");
                assert!(matches!(err, SolenError::Permanent { .. }));
                assert!(!err.is_retryable());
                assert_eq!(
                    f.script.requests.lock().expect("requests").len(),
                    replies.len()
                );
                f.assert_drained();
            }
            let f = Fixture::new(wire, &[]).await;
            assert_eq!(f.channel.send(&message("  ")).await.expect("empty"), None);
            assert_eq!(
                f.send("  ").await.expect("empty").status,
                DeliveryStatus::Delivered
            );
            f.assert_wire(&[], 0);
        }
    }

    struct CancelOnRecheck(Arc<AtomicUsize>);
    impl CancelTokenPort for CancelOnRecheck {
        fn is_cancelled(&self) -> bool {
            self.0.fetch_add(1, Ordering::AcqRel) > 0
        }
        fn cancelled(&self) -> BoxFuture<'_, ()> {
            Box::pin(std::future::pending())
        }
        fn cancel_probe(&self) -> Arc<dyn Fn() -> bool + Send + Sync> {
            let checks = self.0.clone();
            Arc::new(move || checks.load(Ordering::Acquire) >= 2)
        }
    }

    #[tokio::test]
    async fn pre_dispatch_cancel_cleans_waiters_and_never_posts() {
        for wire in [Wire::Http, Wire::Ws] {
            let f = Fixture::new(wire, &[]).await;
            f.script.cancel.0.cancel();
            assert!(matches!(
                f.send("test").await,
                Err(SolenError::Cancelled { .. })
            ));
            let cancel = CancelOnRecheck(Arc::default());
            let result = f
                .channel
                .send_with_receipt(&message("test"), Some(&cancel))
                .await;
            assert!(matches!(result, Err(SolenError::Cancelled { .. })));
            assert_eq!(cancel.0.load(Ordering::Acquire), 2);
            f.assert_drained();
            f.assert_wire(&[], 0);
        }
    }

    struct CancellingStore(CancellationToken);

    impl SecretStore for CancellingStore {
        fn resolve<'a>(
            &'a self,
            _name: &'a str,
        ) -> BoxFuture<'a, Result<Option<SecretValue>, SolenError>> {
            Box::pin(async move {
                self.0.cancel();
                Ok(Some(SecretValue::new("test-token")))
            })
        }
        fn put<'a>(
            &'a self,
            _name: &'a str,
            _value: &'a SecretValue,
            _updated: i64,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            Box::pin(async { Ok(()) })
        }
        fn delete<'a>(&'a self, _name: &'a str) -> BoxFuture<'a, Result<(), SolenError>> {
            Box::pin(async { Ok(()) })
        }
        fn list_names(&self) -> BoxFuture<'_, Result<Vec<String>, SolenError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    #[tokio::test]
    async fn token_resolution_cannot_dispatch_after_cancellation() {
        let mut fixture = Fixture::new(Wire::Http, &[]).await;
        let channel = Arc::get_mut(&mut fixture.channel).expect("sole channel");
        channel.config.access_token_ref = Some("onebot_secret".into());
        assert!(matches!(
            channel.send_with_receipt(&message("test"), None).await,
            Err(SolenError::Permanent { .. })
        ));
        channel.secret_store = Some(Arc::new(CancellingStore(fixture.script.cancel.0.clone())));
        assert!(matches!(
            fixture.send("test").await,
            Err(SolenError::Cancelled { .. })
        ));
        assert!(fixture.script.cancel.is_cancelled());
        fixture.assert_wire(&[], 0);
    }

    #[tokio::test]
    async fn oversized_http_body_is_not_a_rejection_or_a_confirmation() {
        let mut fixture = Fixture::new(Wire::Http, &[Reply::Ok]).await;
        Arc::get_mut(&mut fixture.channel)
            .expect("sole channel")
            .config
            .max_http_response_bytes = 4;
        let receipt = fixture.send("test").await.expect("uncertain");
        assert_eq!(receipt.status, DeliveryStatus::Uncertain);
        assert!(!receipt.has_confirmed_delivery());
        fixture.assert_wire(&["test".into()], 0);
    }

    #[tokio::test]
    async fn queued_confirmation_wins_over_simultaneous_cancel_and_stops_next_chunk() {
        for (size, status) in [
            (100, DeliveryStatus::Delivered),
            (250, DeliveryStatus::PartialDelivered),
        ] {
            let f = Fixture::new(Wire::Ws, &[Reply::ConfirmAndCancel]).await;
            let receipt = f.send(&"x".repeat(size)).await.expect("confirmed");
            assert_eq!(receipt.status, status);
            assert_eq!(receipt.delivered_text, "x".repeat(100));
            assert_eq!(receipt.message_ids, ["1"]);
            f.assert_wire(&["x".repeat(100)], 1);
        }
        let f = Fixture::new(Wire::Ws, &[Reply::Full]).await;
        assert!(matches!(
            f.send("test").await,
            Err(SolenError::Transient { .. })
        ));
        let f = Fixture::new(Wire::Ws, &[Reply::Ok, Reply::Full]).await;
        assert_eq!(
            f.send(&"x".repeat(250)).await.expect("partial").status,
            DeliveryStatus::PartialDelivered
        );
    }

    #[tokio::test(start_paused = true)]
    async fn websocket_timeout_does_not_leave_a_waiter() {
        check_uncertain(Wire::Ws, Reply::Silent).await;
    }

    #[tokio::test]
    async fn http_timeout_after_dispatch_is_uncertain() {
        for confirmed in [false, true] {
            let mut replies = Vec::new();
            if confirmed {
                replies.push(Reply::Ok);
            }
            replies.push(Reply::Silent);
            let mut f = Fixture::new(Wire::Http, &replies).await;
            Arc::get_mut(&mut f.channel)
                .expect("sole channel")
                .config
                .http_timeout_ms = 1000;
            let receipt = f.send(&"x".repeat(250)).await.expect("uncertain");
            assert_eq!(receipt.status, DeliveryStatus::Uncertain);
            assert_eq!(receipt.message_ids.len(), usize::from(confirmed));
        }
    }

    // The first pending cancellation future races the request, the second the response body.
    struct CancelAtBody(Arc<AtomicUsize>);
    impl CancelTokenPort for CancelAtBody {
        fn is_cancelled(&self) -> bool {
            self.0.load(Ordering::Acquire) >= 2
        }
        fn cancelled(&self) -> BoxFuture<'_, ()> {
            Box::pin(async move {
                if self.0.fetch_add(1, Ordering::AcqRel) == 0 {
                    std::future::pending::<()>().await;
                }
            })
        }
        fn cancel_probe(&self) -> Arc<dyn Fn() -> bool + Send + Sync> {
            let polls = self.0.clone();
            Arc::new(move || polls.load(Ordering::Acquire) >= 2)
        }
    }

    #[tokio::test]
    async fn cancellation_while_reading_the_body_is_uncertain() {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind");
        let channel = channel(Some(format!(
            "http://{}",
            listener.local_addr().expect("address")
        )));
        let cancel = CancelAtBody(Arc::default());
        let server = async {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buf = [0_u8; 4096];
            assert!(stream.read(&mut buf).await.expect("read") > 0);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{")
                .await
                .expect("headers");
            stream
        };
        let request = message("test");
        let send = channel.send_with_receipt(&request, Some(&cancel));
        let (result, _stream) =
            tokio::time::timeout(Duration::from_secs(3), async { tokio::join!(send, server) })
                .await
                .expect("prompt cancellation");
        let receipt = result.expect("receipt");
        assert!(cancel.is_cancelled());
        assert_eq!(receipt.status, DeliveryStatus::Uncertain);
        assert!(receipt.delivered_text.is_empty());
        assert_eq!(channel.metrics_snapshot().messages_out, 0);
    }
}

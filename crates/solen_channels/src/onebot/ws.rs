//! Forward `WebSocket` reconnect lifecycle, pending API-action correlation with RAII cleanup,
//! and deterministic jittered backoff.

use std::sync::atomic::Ordering;
use std::sync::{Arc, MutexGuard};
use std::time::Duration;

use futures_util::{SinkExt as _, StreamExt as _};
use http::header::AUTHORIZATION;
use serde_json::{Value, json};
use solen_core::error::SolenError;
use solen_core::ports::{CancelTokenPort, WsFrameSender};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::delivery::{ActionFailure, OneBotWsActionReply};
use super::{ActiveWsSlot, OneBotV11Channel};

/// Bounded queue depth for outbound `WebSocket` frames on a forward connection.
const FORWARD_WS_OUTBOUND_QUEUE: usize = 64;
/// Hard cap on concurrently awaited `WebSocket` API actions before Fail-Closed rejection.
const MAX_PENDING_ACTIONS: usize = 128;

struct MpscWsSender {
    tx: mpsc::Sender<String>,
    close_cancel: CancellationToken,
}

impl WsFrameSender for MpscWsSender {
    fn send_text(&self, payload: String) -> Result<(), SolenError> {
        self.tx
            .try_send(payload)
            .map_err(|_err| SolenError::Transient {
                component: "channels",
                detail: "onebot websocket outbound queue full or closed".to_owned(),
            })
    }

    fn close(&self) {
        self.close_cancel.cancel();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionExit {
    HadTraffic,
    ImmediateFailure,
}

/// Removes a pending action entry on drop so timeout, send failure, and future cancellation
/// all clean up without relying on explicit error paths.
struct PendingActionGuard<'a> {
    channel: &'a OneBotV11Channel,
    echo: String,
}

impl Drop for PendingActionGuard<'_> {
    fn drop(&mut self) {
        match self.channel.pending_actions.lock() {
            Ok(mut pending) => {
                drop(pending.remove(&self.echo));
            }
            Err(_lock_err) => {
                aster_forge_logging::error!(
                    "onebot pending_actions lock poisoned during action cleanup"
                );
            }
        }
    }
}

impl OneBotV11Channel {
    // Lock order: active_ws before pending_actions or activity. Never call the sender under lock.
    pub(super) fn active_session(
        &self,
        id: u64,
    ) -> Result<Option<MutexGuard<'_, Option<ActiveWsSlot>>>, SolenError> {
        let active = self
            .active_ws
            .lock()
            .map_err(|_lock_err| SolenError::Internal {
                component: "channels",
                detail: "onebot active_ws lock poisoned".into(),
            })?;
        Ok(active
            .as_ref()
            .is_some_and(|slot| slot.conn_id == id)
            .then_some(active))
    }

    pub(super) fn register_ws_connection(&self, sender: Arc<dyn WsFrameSender>) -> u64 {
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::AcqRel);
        let previous = {
            let Ok(mut active) = self.active_ws.lock() else {
                aster_forge_logging::error!("onebot active_ws lock poisoned during connect");
                self.connected.store(false, Ordering::Release);
                sender.close();
                return conn_id;
            };
            let previous = active.replace(ActiveWsSlot { conn_id, sender });
            if previous.is_some() {
                self.clear_pending_actions();
            }
            self.touch_heartbeat();
            self.connected.store(true, Ordering::Release);
            previous
        };
        if let Some(prev) = previous {
            prev.sender.close();
        }
        conn_id
    }

    pub(super) fn unregister_ws_connection(&self, conn_id: u64) {
        match self.active_session(conn_id) {
            Ok(Some(mut active)) => {
                *active = None;
                self.connected.store(false, Ordering::Release);
                self.clear_pending_actions();
            }
            Ok(None) => {}
            Err(err) => {
                self.connected.store(false, Ordering::Release);
                aster_forge_logging::error!(error = %err, "onebot disconnect failed");
            }
        }
        match self.bad_frames.lock() {
            Ok(mut guard) => {
                guard.remove(&conn_id);
            }
            Err(_lock_err) => {
                aster_forge_logging::error!("onebot bad_frames lock poisoned during disconnect");
            }
        }
    }

    fn clear_pending_actions(&self) {
        match self.pending_actions.lock() {
            Ok(mut pending) => pending.clear(),
            Err(_lock_err) => {
                aster_forge_logging::error!("onebot pending_actions lock poisoned during handover");
            }
        }
    }

    fn touch_active_session(&self, conn_id: u64) -> Option<()> {
        match self.active_session(conn_id) {
            Ok(Some(_active)) => {
                self.touch_heartbeat();
                Some(())
            }
            Ok(None) => None,
            Err(err) => {
                aster_forge_logging::error!(error = %err, "onebot heartbeat failed");
                None
            }
        }
    }

    pub(super) async fn run_forward_ws_loop(self: Arc<Self>, cancel: CancellationToken) {
        let Some(ws_url) = self
            .config
            .ws_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
        else {
            aster_forge_logging::warn!("onebot forward_ws loop skipped: ws_url is not configured");
            return;
        };

        let mut attempt: u32 = 0;
        loop {
            if cancel.is_cancelled() {
                break;
            }
            let session_outcome = self.run_single_forward_session(&ws_url, &cancel).await;
            if cancel.is_cancelled() {
                break;
            }
            if session_outcome == SessionExit::HadTraffic {
                attempt = 0;
            } else {
                attempt = attempt.saturating_add(1);
            }
            self.metrics.reconnects.fetch_add(1, Ordering::AcqRel);
            let delay = compute_jittered_backoff(
                self.config.reconnect_initial_ms,
                self.config.reconnect_max_ms,
                attempt,
            );
            aster_forge_logging::warn!(
                attempt = attempt,
                backoff_ms = delay.as_millis(),
                "onebot forward_ws disconnected; scheduling reconnect"
            );
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                () = tokio::time::sleep(delay) => {}
            }
        }
    }

    async fn build_forward_request(
        &self,
        ws_url: &str,
    ) -> Option<tokio_tungstenite::tungstenite::http::Request<()>> {
        let mut request = match ws_url.into_client_request() {
            Ok(req) => req,
            Err(err) => {
                aster_forge_logging::warn!(error = %err, "invalid onebot forward ws_url");
                return None;
            }
        };
        match self.resolve_configured_token().await {
            Ok(Some(token)) => {
                let mut header_val =
                    http::HeaderValue::from_str(&format!("Bearer {token}")).ok()?;
                header_val.set_sensitive(true);
                request.headers_mut().insert(AUTHORIZATION, header_val);
            }
            Ok(None) => {}
            Err(err) => {
                aster_forge_logging::warn!(
                    error_kind = err.kind().as_str(),
                    "failed resolving onebot access_token_ref"
                );
                return None;
            }
        }
        Some(request)
    }

    async fn run_single_forward_session(
        self: &Arc<Self>,
        ws_url: &str,
        cancel: &CancellationToken,
    ) -> SessionExit {
        let Some(request) = self.build_forward_request(ws_url).await else {
            return SessionExit::ImmediateFailure;
        };

        let mut ws_cfg = WebSocketConfig::default();
        ws_cfg.max_frame_size = Some(self.config.max_ws_frame_bytes);
        ws_cfg.max_message_size = Some(self.config.max_ws_frame_bytes);

        let connect_fut =
            tokio_tungstenite::connect_async_with_config(request, Some(ws_cfg), false);
        let connect_res = tokio::select! {
            biased;
            () = cancel.cancelled() => return SessionExit::ImmediateFailure,
            res = connect_fut => res,
        };
        let (ws_stream, _resp) = match connect_res {
            Ok(pair) => pair,
            Err(err) => {
                aster_forge_logging::warn!(error = %err, "onebot forward_ws connect failed");
                return SessionExit::ImmediateFailure;
            }
        };

        let (mut ws_sink, mut ws_read) = ws_stream.split();
        let (out_tx, mut out_rx) = mpsc::channel::<String>(FORWARD_WS_OUTBOUND_QUEUE);
        let session_cancel = cancel.child_token();
        let sender = Arc::new(MpscWsSender {
            tx: out_tx,
            close_cancel: session_cancel.clone(),
        });
        let conn_id = self.register_ws_connection(sender);
        let heartbeat_timeout = Duration::from_secs(self.config.heartbeat_timeout_secs.max(5));
        let mut had_traffic = false;
        let deadline = tokio::time::sleep(heartbeat_timeout);
        tokio::pin!(deadline);
        let mut inbound = JoinSet::new();

        loop {
            tokio::select! {
                biased;
                () = session_cancel.cancelled() => {
                    drop(tokio::time::timeout(Duration::from_millis(500), ws_sink.send(WsMessage::Close(None))).await);
                    break;
                }
                () = &mut deadline => {
                    aster_forge_logging::warn!("onebot forward_ws heartbeat timeout elapsed; reconnecting");
                    break;
                }
                Some(_) = inbound.join_next(), if !inbound.is_empty() => {}
                maybe_out = out_rx.recv() => {
                    let Some(payload) = maybe_out else {
                        break;
                    };
                    if !matches!(session_cancel.run_until_cancelled(ws_sink.send(WsMessage::Text(payload.into()))).await, Some(Ok(()))) {
                        break;
                    }
                }
                frame = ws_read.next() => {
                    let Some(frame_res) = frame else {break;};
                    let Some(Some(valid)) = session_cancel.run_until_cancelled(self.process_ws_frame(
                        frame_res, &mut ws_sink, &mut inbound, conn_id
                    )).await else {break;};
                    if valid {
                        had_traffic = true;
                        deadline.set(tokio::time::sleep(heartbeat_timeout));
                    }
                }
            }
        }

        inbound.shutdown().await;
        self.unregister_ws_connection(conn_id);
        if had_traffic {
            SessionExit::HadTraffic
        } else {
            SessionExit::ImmediateFailure
        }
    }

    async fn process_ws_frame<S>(
        self: &Arc<Self>,
        frame_res: Result<WsMessage, tokio_tungstenite::tungstenite::Error>,
        ws_sink: &mut S,
        inbound: &mut JoinSet<()>,
        conn_id: u64,
    ) -> Option<bool>
    where
        S: futures_util::Sink<WsMessage, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
    {
        match frame_res {
            Ok(WsMessage::Text(text)) => {
                let (valid, event) = match self.route_inbound(conn_id, &text) {
                    Ok(outcome) => outcome,
                    Err(err) => {
                        aster_forge_logging::warn!(
                            error_kind = err.kind().as_str(),
                            "invalid onebot frame"
                        );
                        return Some(false);
                    }
                };
                if let Some(event) = event {
                    if inbound.len() < solen_core::ports::MAX_WS_INBOUND_TASKS {
                        let channel = Arc::clone(self);
                        inbound.spawn(async move {
                            if let Err(err) = channel.handle_message_event(event).await {
                                aster_forge_logging::warn!(
                                    error_kind = err.kind().as_str(),
                                    "onebot inbound dispatch failed"
                                );
                            }
                        });
                    } else {
                        aster_forge_logging::warn!(
                            "onebot inbound capacity exceeded; dropping message"
                        );
                    }
                }
                Some(valid)
            }
            Ok(WsMessage::Ping(data)) => {
                self.touch_active_session(conn_id)?;
                ws_sink
                    .send(WsMessage::Pong(data))
                    .await
                    .ok()
                    .map(|()| true)
            }
            Ok(WsMessage::Pong(_)) => {
                self.touch_active_session(conn_id)?;
                Some(true)
            }
            Ok(WsMessage::Close(_)) => None,
            Ok(WsMessage::Binary(_) | WsMessage::Frame(_)) => Some(false),
            Err(err) => {
                aster_forge_logging::warn!(error = %err, "onebot forward_ws read error");
                None
            }
        }
    }

    fn register_pending_action<'a>(
        &'a self,
        echo: &str,
        waiter: oneshot::Sender<OneBotWsActionReply>,
    ) -> Result<PendingActionGuard<'a>, SolenError> {
        let mut pending =
            self.pending_actions
                .lock()
                .map_err(|_lock_err| SolenError::Internal {
                    component: "channels",
                    detail: "onebot pending_actions lock poisoned".to_owned(),
                })?;
        if pending.len() >= MAX_PENDING_ACTIONS {
            return Err(SolenError::Transient {
                component: "channels",
                detail: format!("onebot ws pending actions limit {MAX_PENDING_ACTIONS} reached"),
            });
        }
        pending.insert(echo.to_owned(), waiter);
        Ok(PendingActionGuard {
            channel: self,
            echo: echo.to_owned(),
        })
    }

    pub(super) async fn call_ws_action_classified(
        &self,
        action: &str,
        params: Value,
        cancel: Option<&dyn CancelTokenPort>,
    ) -> Result<Value, ActionFailure> {
        use ActionFailure::{CancelledBeforeSend, DefiniteFailure, Uncertain};
        if cancel.is_some_and(CancelTokenPort::is_cancelled) {
            return Err(CancelledBeforeSend);
        }
        let echo = Uuid::new_v4().simple().to_string();
        let (tx, mut rx) = oneshot::channel();
        let (sender, _pending_guard) = {
            let guard = self
                .active_ws
                .lock()
                .map_err(|_lock_err| SolenError::Internal {
                    component: "channels",
                    detail: "onebot active_ws lock poisoned".to_owned(),
                })
                .map_err(DefiniteFailure)?;
            let slot = guard.as_ref().ok_or_else(|| {
                DefiniteFailure(SolenError::Transient {
                    component: "channels",
                    detail: format!("onebot websocket not connected for action '{action}'"),
                })
            })?;
            (
                Arc::clone(&slot.sender),
                self.register_pending_action(&echo, tx)
                    .map_err(DefiniteFailure)?,
            )
        };

        let frame = json!({
            "action": action,
            "params": params,
            "echo": echo,
        })
        .to_string();
        if cancel.is_some_and(CancelTokenPort::is_cancelled) {
            return Err(CancelledBeforeSend);
        }
        sender.send_text(frame).map_err(DefiniteFailure)?;

        let timeout = Duration::from_millis(self.config.http_timeout_ms.max(500));
        tokio::select! {
            biased;
            received = &mut rx => match received {
                Ok(OneBotWsActionReply::Confirmed(resp)) => Ok(resp.data),
                Ok(OneBotWsActionReply::DefiniteFailure(err)) => Err(DefiniteFailure(err)),
                Ok(OneBotWsActionReply::Uncertain(err)) => Err(Uncertain(err)),
                Err(_closed) => Err(Uncertain(SolenError::Transient {
                    component: "channels",
                    detail: format!("onebot ws disconnected while awaiting '{action}'"),
                })),
            },
            () = crate::cancelled(cancel) => Err(ActionFailure::cancelled_in_flight()),
            () = tokio::time::sleep(timeout) => Err(Uncertain(SolenError::Transient {
                component: "channels",
                detail: format!("onebot ws action '{action}' timed out"),
            })),
        }
    }
}

/// Computes deterministic jittered exponential backoff within `[initial_ms, max_ms]`.
#[must_use]
pub fn compute_jittered_backoff(initial_ms: u64, max_ms: u64, attempt: u32) -> Duration {
    let base_floor = initial_ms.max(50);
    let ceiling = max_ms.max(base_floor);
    let exp = attempt.min(16);
    let multiplier = 1_u64.checked_shl(exp).unwrap_or(u64::MAX);
    let raw = base_floor.saturating_mul(multiplier).min(ceiling);
    // Deterministic 0..=25% positive jitter avoids thundering herd without RNG overhead.
    let jitter_span = (raw / 4).max(1);
    let jitter = u64::from(attempt.saturating_mul(37) % 100).saturating_mul(jitter_span) / 100;
    Duration::from_millis(raw.saturating_add(jitter).min(ceiling))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use aster_forge_utils::time::TimeSource;
    use chrono::{DateTime, Utc};
    use serde_json::{Value, json};
    use solen_core::config::{OneBotConnectionMode, OneBotV11Config};
    use solen_core::error::{ErrorKind, SolenError};
    use solen_core::ports::{ReverseWsIngressPort, WsFrameSender};

    use super::super::{OneBotChannelDeps, OneBotV11Channel};
    use super::MAX_PENDING_ACTIONS;

    struct FixedClock(i64);

    impl TimeSource for FixedClock {
        fn now(&self) -> DateTime<Utc> {
            DateTime::<Utc>::from_timestamp(self.0, 0).expect("ts")
        }
    }

    #[derive(Default)]
    struct CaptureSender {
        sent: Mutex<Vec<Value>>,
    }

    impl WsFrameSender for CaptureSender {
        fn send_text(&self, payload: String) -> Result<(), SolenError> {
            let parsed: Value =
                serde_json::from_str(&payload).map_err(|_err| SolenError::Internal {
                    component: "channels",
                    detail: "test sender expected JSON".to_owned(),
                })?;
            self.sent.lock().expect("lock").push(parsed);
            Ok(())
        }

        fn close(&self) {}
    }

    fn channel(timeout_ms: u64) -> Arc<OneBotV11Channel> {
        Arc::new(
            OneBotV11Channel::new(
                OneBotV11Config {
                    enabled: true,
                    mode: OneBotConnectionMode::ReverseWs,
                    http_timeout_ms: timeout_ms,
                    ..OneBotV11Config::default()
                },
                OneBotChannelDeps {
                    secret_store: None,
                    time_source: Arc::new(FixedClock(1_700_000_000)),
                    inbound_sink: None,
                    image_fetcher: None,
                },
            )
            .expect("channel"),
        )
    }

    #[test]
    fn reconnect_delay_includes_jitter_and_respects_ceiling() {
        for (attempt, millis) in [
            (0, 500),
            (1, 1092),
            (2, 2370),
            (3, 4110),
            (4, 5000),
            (u32::MAX, 5000),
        ] {
            assert_eq!(
                super::compute_jittered_backoff(500, 5000, attempt),
                Duration::from_millis(millis)
            );
        }
    }

    fn pending_len(channel: &OneBotV11Channel) -> usize {
        channel.pending_actions.lock().expect("lock").len()
    }

    async fn wait_for_frame(sender: &CaptureSender, index: usize) -> String {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(frame) = sender.sent.lock().expect("lock").get(index) {
                    return frame
                        .get("echo")
                        .and_then(Value::as_str)
                        .expect("echo")
                        .to_owned();
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("outbound action frame")
    }

    #[tokio::test]
    async fn pending_actions_limit_cancel_cleanup_and_concurrent_recovery() {
        let channel = channel(10_000);
        let sender = Arc::new(CaptureSender::default());
        let conn_id = channel.on_connected(Arc::clone(&sender) as Arc<dyn WsFrameSender>);

        let mut handles = Vec::new();
        for _ in 0..MAX_PENDING_ACTIONS {
            let ch = Arc::clone(&channel);
            handles.push(tokio::spawn(async move {
                ch.call_action("get_msg", json!({})).await
            }));
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while sender.sent.lock().expect("lock").len() < MAX_PENDING_ACTIONS {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("all pending actions registered");
        assert_eq!(pending_len(&channel), MAX_PENDING_ACTIONS);

        let rejected = tokio::time::timeout(
            Duration::from_secs(2),
            channel.call_action("get_msg", json!({})),
        )
        .await
        .expect("limit rejection is immediate")
        .expect_err("over-limit action must fail closed");
        assert_eq!(rejected.kind(), ErrorKind::Transient);
        assert_eq!(pending_len(&channel), MAX_PENDING_ACTIONS);

        let cancelled = handles.pop().expect("spawned handle");
        cancelled.abort();
        drop(cancelled.await);
        let after_cancel = MAX_PENDING_ACTIONS.saturating_sub(1);
        tokio::time::timeout(Duration::from_secs(2), async {
            while pending_len(&channel) != after_cancel {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("cancelled future removes pending entry via drop guard");

        for handle in handles {
            handle.abort();
            drop(handle.await);
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while pending_len(&channel) != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("all guards cleaned");

        let ch = Arc::clone(&channel);
        let call = tokio::spawn(async move { ch.call_action("get_msg", json!({})).await });
        let echo = wait_for_frame(&sender, MAX_PENDING_ACTIONS).await;
        let response = json!({"echo": echo, "status": "ok", "retcode": 0, "data": {"ok": true}});
        channel
            .on_text_frame(conn_id, response.to_string())
            .await
            .expect("response handled");
        let data = call.await.expect("join").expect("action succeeds");
        assert_eq!(data.get("ok"), Some(&json!(true)));
        assert_eq!(pending_len(&channel), 0);
    }

    #[tokio::test]
    async fn timeout_cancel_and_late_reply_cleanup_with_fail_closed_envelope() {
        let channel = channel(1);
        let sender = Arc::new(CaptureSender::default());
        channel.on_connected(Arc::clone(&sender) as Arc<dyn WsFrameSender>);

        // Timeout path removes the pending waiter and a late reply is safely ignored.
        let timed_out = tokio::time::timeout(
            Duration::from_secs(2),
            channel.call_action("get_msg", json!({})),
        )
        .await
        .expect("action returns after configured minimum timeout")
        .expect_err("timeout must fail");
        assert_eq!(timed_out.kind(), ErrorKind::Transient);
        assert_eq!(pending_len(&channel), 0);
        let late_echo = wait_for_frame(&sender, 0).await;
        let late = json!({"echo": late_echo, "status": "ok", "retcode": 0, "data": {}});
        channel
            .handle_inbound_text_frame(late.to_string())
            .await
            .expect("late reply ignored");
        assert_eq!(pending_len(&channel), 0);

        // Missing `retcode` envelope rejects the waiting caller explicitly.
        let ch = Arc::clone(&channel);
        let call = tokio::spawn(async move { ch.call_action("get_msg", json!({})).await });
        let echo = wait_for_frame(&sender, 1).await;
        let invalid = json!({"echo": echo, "status": "ok", "data": {}});
        channel
            .handle_inbound_text_frame(invalid.to_string())
            .await
            .expect("invalid envelope consumed");
        let rejected = call
            .await
            .expect("join")
            .expect_err("missing retcode fails");
        assert_eq!(rejected.kind(), ErrorKind::Permanent);
        assert_eq!(pending_len(&channel), 0);

        // Subsequent valid response still correlates cleanly.
        let ch = Arc::clone(&channel);
        let call = tokio::spawn(async move { ch.call_action("get_msg", json!({})).await });
        let echo = wait_for_frame(&sender, 2).await;
        let ok = json!({"echo": echo, "status": "ok", "retcode": 0, "data": {"n": 1}});
        channel
            .handle_inbound_text_frame(ok.to_string())
            .await
            .expect("valid response");
        let data = call.await.expect("join").expect("action succeeds");
        assert_eq!(data.get("n"), Some(&json!(1)));
    }

    #[tokio::test]
    async fn replacing_ws_retires_waiters_and_ignores_old_echoes() {
        let channel = channel(10_000);
        let old_sender = Arc::new(CaptureSender::default());
        let old = channel.on_connected(old_sender.clone());
        let invoke = || {
            let channel = channel.clone();
            tokio::spawn(async move { channel.call_action("get_msg", json!({})).await })
        };
        let retired = invoke();
        wait_for_frame(&old_sender, 0).await;
        let sender = Arc::new(CaptureSender::default());
        let current = channel.on_connected(sender.clone());
        assert_eq!(pending_len(&channel), 0);
        assert_eq!(
            retired.await.expect("join").expect_err("retired").kind(),
            ErrorKind::Transient
        );
        let active = invoke();
        let echo = wait_for_frame(&sender, 0).await;
        let reply = json!({"echo":echo,"status":"ok","retcode":0,"data":{}}).to_string();
        channel
            .on_text_frame(old, reply.clone())
            .await
            .expect("ignored");
        channel.on_disconnected(old);
        assert_eq!(pending_len(&channel), 1);
        channel
            .on_text_frame(current, reply)
            .await
            .expect("current");
        active.await.expect("join").expect("action succeeds");
        assert_eq!(pending_len(&channel), 0);
    }

    #[tokio::test]
    async fn poisoned_pending_lock_returns_explicit_internal_error() {
        let channel = channel(1_000);
        let sender = Arc::new(CaptureSender::default());
        channel.on_connected(sender as Arc<dyn WsFrameSender>);
        let poison_target = Arc::clone(&channel);
        let joined = std::thread::spawn(move || {
            let _held = poison_target.pending_actions.lock().expect("lock");
            panic!("intentional poison for lock-error test");
        })
        .join();
        assert!(joined.is_err(), "poisoning thread must panic");

        let err = channel
            .call_action("get_msg", json!({}))
            .await
            .expect_err("poisoned lock must fail closed");
        assert_eq!(err.kind(), ErrorKind::Internal);
        assert!(err.to_string().contains("lock poisoned"));

        let route_err = channel
            .route_frame(1, r#"{"echo":"e","status":"ok","retcode":0}"#)
            .expect_err("route_frame must surface poisoned pending lock");
        assert_eq!(route_err.kind(), ErrorKind::Internal);
    }
}

//! QQ wire envelopes and credential-scoped HTTPS exchange.
use super::{
    QqOfficialChannel, denied, failed,
    passive_seq::{InFlightSend, PassiveTriggerSlot, Reserve},
    stopped,
};
use crate::{
    endpoint_policy::{CustomEndpoints, Endpoint, Purpose},
    token_cache::IssuedToken,
};
use aster_forge_utils::time::TimeSource;
use serde_json::{Value, json};
use solen_core::{
    channel::{ChannelKind, ConversationKey},
    config::QqOfficialConfig,
    content::ContentBlock,
    error::SolenError,
    policy::ChatVisibility,
    ports::{
        BoxFuture, CancelTokenPort, DeferredEnrichment, InboundAdmissionOutcome as Admission,
        InboundMessage, SecretValue, WebhookAdmissionRequest, WebhookHttpStatus as Status,
        WebhookResponse,
    },
};
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio_tungstenite::tungstenite::Bytes;
use tokio_util::sync::CancellationToken;
use url::Url;

pub(super) fn endpoints(c: &QqOfficialConfig) -> Result<(Endpoint, Endpoint), SolenError> {
    let custom = CustomEndpoints(c.allow_custom_endpoints);
    let auth = Endpoint::parse(&c.token_url, Purpose::QqAuth, custom)?;
    let api = if c.sandbox {
        aster_forge_logging::warn!("qq_official_sandbox_legacy_compat");
        Endpoint::parse(
            "https://sandbox.api.sgroup.qq.com",
            Purpose::QqSandbox,
            custom,
        )?
    } else {
        Endpoint::parse(&c.api_base, Purpose::QqApi, custom)?
    };
    Ok((auth, api))
}
pub(super) fn opaque(s: &str) -> bool {
    (1..=128).contains(&s.len()) && !s.chars().any(|c| c.is_whitespace() || c.is_control())
}
fn segment(s: &str) -> bool {
    opaque(s) && !matches!(s, "." | "..") && !s.contains(['/', '\\', '?', '#', '%', ':'])
}
pub(super) fn target(base: &Endpoint, key: &str) -> Result<Url, SolenError> {
    let invalid = || denied("invalid_target");
    let (kind, id) = key
        .strip_prefix("official:group:")
        .map(|s| ("groups", s))
        .or_else(|| key.strip_prefix("official:dm:").map(|s| ("users", s)))
        .filter(|(_, s)| segment(s))
        .ok_or_else(invalid)?;
    let mut url = Url::parse(base.base()).map_err(|_error| invalid())?;
    url.path_segments_mut()
        .map_err(|()| invalid())?
        .pop_if_empty()
        .extend(["v2", kind, id, "messages"]);
    Ok(url)
}
fn media(d: &Value, cap: usize) -> (Vec<ContentBlock>, Vec<String>) {
    let mut text = d
        .get("content")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let mut images = vec![];
    for a in d
        .get("attachments")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(16)
    {
        let mime = a
            .get("content_type")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if mime.starts_with("image/")
            && images.len() < cap
            && let Some(raw) = a.get("url").and_then(Value::as_str)
            && raw.len() <= 4096
            && let Ok(u) = Url::parse(raw)
            && matches!(u.scheme(), "https" | "http")
            && u.has_host()
            && u.username().is_empty()
            && u.password().is_none()
        {
            images.push(u.to_string());
        } else {
            text.push_str("[attachment omitted]");
        }
    }
    if d.get("ark").is_some_and(|a| !a.is_null()) {
        text.push_str("[card omitted]");
    }
    let blocks = if text.is_empty() {
        vec![]
    } else {
        vec![ContentBlock::Text { text }]
    };
    (blocks, images)
}
fn aliases(v: &Value, id: &str) -> Result<(String, Vec<String>), Status> {
    let bad = Status::BadRequest;
    let event_id = format!("msg:{id}");
    // message_scene.ext is untrusted correlation data, never a dedup or authority key.
    let mut dedup_keys = vec![event_id.clone()];
    if let Some(outer) = v.get("id") {
        let alias = outer.as_str().filter(|s| opaque(s)).ok_or(bad)?;
        dedup_keys.push(format!("event:{alias}"));
    }
    Ok((event_id, dedup_keys))
}
#[derive(Clone, Copy)]
enum Ack {
    Done,
    Retry,
}
fn ack(retry: Ack) -> WebhookResponse {
    WebhookResponse {
        status: Status::Ok,
        body: json!({"op":12,"d":u8::from(matches!(retry,Ack::Retry))}).to_string(),
    }
}
impl QqOfficialChannel {
    async fn revoke_watermark(
        &self,
        conversation_key: &ConversationKey,
        event: i64,
        now: i64,
    ) -> WebhookResponse {
        // Freeze local slots and watermark before awaiting persistence so in-flight sends stop
        // immediately; a persistence failure keeps the freeze and asks the platform to retry.
        self.tracker
            .revoke_conversation(conversation_key.as_str(), event, now);
        let persisted = self
            .deps
            .revocations
            .advance_revocation(conversation_key.as_str(), event)
            .await
            .is_ok();
        ack(if persisted { Ack::Done } else { Ack::Retry })
    }
    fn event_time(&self, d: &Value, kind: &str, now: i64) -> Result<i64, Status> {
        let bad = Status::BadRequest;
        let revoke = matches!(kind, "GROUP_DEL_ROBOT" | "FRIEND_DEL");
        let event = d
            .get("timestamp")
            .and_then(Value::as_str)
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.timestamp())
            .or_else(|| {
                if revoke {
                    d.get("timestamp").and_then(Value::as_i64)
                } else {
                    None
                }
            })
            .ok_or(bad)?;
        if event
            > now.saturating_add(
                i64::try_from(self.config.replay_window_secs).map_err(|_error| bad)?,
            )
        {
            return Err(bad);
        }
        Ok(event)
    }
    pub(super) async fn dispatch(&self, v: &Value) -> Result<WebhookResponse, Status> {
        let bad = Status::BadRequest;
        let kind = v.get("t").and_then(Value::as_str).ok_or(bad)?;
        let (group, revoke, path) = match kind {
            "GROUP_AT_MESSAGE_CREATE" => (true, false, "/group_openid"),
            "C2C_MESSAGE_CREATE" => (false, false, "/author/user_openid"),
            "GROUP_DEL_ROBOT" => (true, true, "/group_openid"),
            "FRIEND_DEL" => (false, true, "/openid"),
            _ => return Ok(ack(Ack::Done)),
        };
        if self.ensure_revocations_loaded().await.is_err() {
            return Ok(ack(Ack::Retry));
        }
        let d = v.get("d").ok_or(bad)?;
        let field = |p: &str| d.pointer(p).and_then(Value::as_str).filter(|s| segment(s));
        let target = field(path)
            .or_else(|| {
                (kind == "FRIEND_DEL")
                    .then(|| field("/user_openid"))
                    .flatten()
            })
            .ok_or(bad)?;
        let (scope, visibility) = if group {
            ("group", ChatVisibility::Group)
        } else {
            ("dm", ChatVisibility::Direct)
        };
        let conversation_key =
            ConversationKey::parse(format!("official:{scope}:{target}")).map_err(|_error| bad)?;
        let now = self.now();
        let event = self.event_time(d, kind, now)?;
        if revoke {
            return Ok(self.revoke_watermark(&conversation_key, event, now).await);
        }
        let sender = if group {
            field("/author/member_openid").ok_or(bad)?
        } else {
            target
        };
        let id = d
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| opaque(s))
            .ok_or(bad)?;
        let (event_id, dedup_keys) = aliases(v, id)?;
        let (window, max) = if group {
            (self.config.group_passive_window_secs, 5)
        } else {
            (3600, 4)
        };
        let deadline = event
            .checked_add(i64::try_from(window).map_err(|_error| bad)?)
            .ok_or(bad)?;
        let hook = match self.tracker.reserve(
            self.key(conversation_key.as_str(), id),
            event,
            deadline,
            max,
            now,
        ) {
            Reserve::Ignored => return Ok(ack(Ack::Done)),
            Reserve::Busy => return Ok(ack(Ack::Retry)),
            Reserve::Ready(h) => h,
        };
        let (blocks, image_locators) = media(d, self.config.max_images_per_message);
        let channel = ChannelKind::QqOfficial;
        let enrichment = (!image_locators.is_empty()).then(|| DeferredEnrichment {
            channel,
            conversation_key: conversation_key.clone(),
            platform_msg_id: id.into(),
            quote_message_id: None,
            image_locators,
        });
        let message = InboundMessage {
            channel,
            conversation_key,
            event_id,
            platform_msg_id: Some(id.into()),
            sender_id: sender.into(),
            sender_name: sender.into(),
            visibility,
            mentions_bot: true,
            blocks,
            model_alias: None,
        };
        let req = WebhookAdmissionRequest {
            message,
            dedup_keys,
            enrichment,
            on_admitted: Some(hook),
        };
        match self.deps.ingress.admit_webhook(req).await {
            Ok(Admission::Closing) => Err(Status::ServiceUnavailable),
            Ok(Admission::Busy { .. }) | Err(_) => Ok(ack(Ack::Retry)),
            Ok(Admission::Accepted | Admission::Ignored { .. } | Admission::Duplicate) => {
                Ok(ack(Ack::Done))
            }
        }
    }
}

pub(super) struct Response {
    pub status: u16,
    pub body: Value,
    pub delay: u64,
}
/// Decodes a completed HTTP response; explicit 4xx status semantics survive non-JSON bodies.
pub(super) fn decode_response(status: u16, delay: u64, bytes: &[u8]) -> Result<Response, Failure> {
    if bytes.is_empty() || status == 401 {
        return Ok(Response {
            status,
            body: Value::Null,
            delay,
        });
    }
    match serde_json::from_slice(bytes) {
        Ok(body) => Ok(Response {
            status,
            body,
            delay,
        }),
        // 4xx without JSON cannot carry an explicit permanent code; classify by HTTP status.
        Err(_error) if (400..500).contains(&status) => Ok(Response {
            status,
            body: Value::Null,
            delay,
        }),
        Err(_error) => Err(Failure::Unknown),
    }
}
#[derive(Debug)]
pub(super) enum Failure {
    Connect,
    Unknown,
    Denied(SolenError),
    // Slot was revoked while the request future was in flight (bytes may or may not be written).
    Revoked,
}
impl Response {
    pub fn code(&self) -> Option<i64> {
        let mut result = None;
        for name in ["code", "err_code"] {
            if let Some(v) = self.body.get(name) {
                let n = v.as_i64()?;
                if n != 0 {
                    if result.is_some_and(|prev| prev != n) {
                        return None;
                    }
                    result = Some(n);
                }
            }
        }
        Some(result.unwrap_or(0))
    }
    pub fn issued(&self) -> Result<(SecretValue, u64), SolenError> {
        if !(200..300).contains(&self.status) || self.code() != Some(0) {
            return Err(failed());
        }
        let token = self
            .body
            .get("access_token")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic()))
            .ok_or_else(failed)?;
        let ttl = match self.body.get("expires_in") {
            Some(Value::String(s)) if s.bytes().all(|b| b.is_ascii_digit()) => s.parse().ok(),
            Some(v) => v.as_u64(),
            None => None,
        }
        .filter(|n| *n > 0)
        .ok_or_else(failed)?;
        Ok((SecretValue::new(token), ttl))
    }
}
pub(super) type SendGate<'a> = &'a (dyn Fn() -> Result<(), SolenError> + Send + Sync);
// Holdable synchronous view of the caller's real cancellation state plus an abandonment latch
// for attempts that stopped without cancellation (drop, expiry, gate denial, revocation). The
// connection task checks it at the frame-release boundary, so a bare waker notification never
// stands in for cancellation.
#[derive(Clone)]
struct CancelFlag {
    probe: Arc<dyn Fn() -> bool + Send + Sync>,
    abandoned: Arc<AtomicBool>,
}
impl CancelFlag {
    fn new(probe: Arc<dyn Fn() -> bool + Send + Sync>) -> Self {
        Self {
            probe,
            abandoned: Arc::new(AtomicBool::new(false)),
        }
    }
    fn cancelled(&self) -> bool {
        (self.probe)()
    }
    fn abandon(&self) {
        self.abandoned.store(true, Ordering::Release);
    }
    fn is_abandoned(&self) -> bool {
        self.abandoned.load(Ordering::Acquire)
    }
    #[cfg(test)]
    fn load(&self, _order: Ordering) -> bool {
        self.cancelled() || self.is_abandoned()
    }
}
struct CallCancel<'a> {
    token: &'a dyn CancelTokenPort,
    flag: CancelFlag,
}
impl<'a> CallCancel<'a> {
    fn new(token: &'a dyn CancelTokenPort) -> Self {
        Self {
            token,
            flag: CancelFlag::new(token.cancel_probe()),
        }
    }
    fn flag(&self) -> CancelFlag {
        self.flag.clone()
    }
    fn wait(&self) -> BoxFuture<'a, ()> {
        let token: &'a dyn CancelTokenPort = self.token;
        token.cancelled()
    }
    fn cancelled(&self) -> bool {
        self.flag.cancelled() || self.token.is_cancelled()
    }
    fn abandon(&self) {
        self.flag.abandon();
    }
}
// Request payload is only released to hyper's connection task after the slot is unrevoked and
// unexpired and the caller's real, synchronously probed cancellation state is not cancelled.
struct GatedBody {
    payload: Option<Bytes>,
    len: u64,
    slot: Arc<PassiveTriggerSlot>,
    clock: Arc<dyn TimeSource>,
    cancel: Option<CancelFlag>,
}
impl GatedBody {
    fn new(payload: Vec<u8>, slot: Arc<PassiveTriggerSlot>, clock: Arc<dyn TimeSource>) -> Self {
        Self {
            len: u64::try_from(payload.len()).unwrap_or(u64::MAX),
            payload: Some(Bytes::from(payload)),
            slot,
            clock,
            cancel: None,
        }
    }
    fn with_cancel(mut self, cancel: CancelFlag) -> Self {
        self.cancel = Some(cancel);
        self
    }
}
impl http_body::Body for GatedBody {
    type Data = Bytes;
    type Error = io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let Some(payload) = self.payload.take() else {
            return Poll::Ready(None);
        };
        let caller_cancelled = self.cancel.as_ref().is_some_and(CancelFlag::cancelled);
        let abandoned = self.cancel.as_ref().is_some_and(CancelFlag::is_abandoned);
        let now = crate::read_now_unix(self.clock.as_ref());
        if caller_cancelled
            || abandoned
            || self.slot.revoked_token().is_cancelled()
            || now >= self.slot.deadline()
        {
            let reason = if caller_cancelled {
                "call_cancelled"
            } else {
                "trigger_inactive"
            };
            return Poll::Ready(Some(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                reason,
            ))));
        }
        Poll::Ready(Some(Ok(http_body::Frame::data(payload))))
    }
    fn is_end_stream(&self) -> bool {
        self.payload.is_none()
    }
    fn size_hint(&self) -> http_body::SizeHint {
        let len = if self.payload.is_some() { self.len } else { 0 };
        http_body::SizeHint::with_exact(len)
    }
}
/// Parks the request future in its slot so revocation can drop it synchronously before the
/// connection task polls the response callback, linearizing authorization with the first write.
struct GuardedSend<'a> {
    slot: &'a Arc<PassiveTriggerSlot>,
    gate: Option<SendGate<'a>>,
    revoked: CancellationToken,
    revoked_wait: Pin<Box<dyn Future<Output = ()> + Send>>,
    expiry_wait: Pin<Box<dyn Future<Output = ()> + Send>>,
    call_cancel: Option<CallCancel<'a>>,
    cancel_wait: Option<BoxFuture<'a, ()>>,
    id: Option<u64>,
    polled: bool,
    watchdog: Option<tokio::task::JoinHandle<()>>,
}
impl<'a> GuardedSend<'a> {
    fn new(
        slot: &'a Arc<PassiveTriggerSlot>,
        gate: Option<SendGate<'a>>,
        future: InFlightSend,
        clock: Arc<dyn TimeSource>,
        cancel: Option<CallCancel<'a>>,
    ) -> Result<Self, Failure> {
        let revoked = slot.revoked_token().clone();
        let Some(id) = slot.install_send(future) else {
            return Err(Failure::Revoked);
        };
        let cancel_wait = cancel.as_ref().map(CallCancel::wait);
        let expiry = CancellationToken::new();
        let watchdog = {
            let slot = Arc::clone(slot);
            let expiry = expiry.clone();
            let deadline = slot.deadline();
            tokio::spawn(async move {
                // Re-read the injected clock in bounded slices instead of trusting one
                // integer-second sleep, so forward or backward clock jumps are observed promptly.
                loop {
                    let remaining = deadline.saturating_sub(crate::read_now_unix(clock.as_ref()));
                    if remaining <= 0 {
                        break;
                    }
                    let wait = Duration::from_secs(u64::try_from(remaining).unwrap_or(1));
                    tokio::time::sleep(wait.min(Duration::from_millis(250))).await;
                }
                expiry.cancel();
                slot.expire_send(id);
            })
        };
        let revoked_wait = Box::pin(revoked.clone().cancelled_owned());
        let expiry_wait = Box::pin(expiry.clone().cancelled_owned());
        Ok(Self {
            slot,
            gate,
            revoked,
            revoked_wait,
            expiry_wait,
            call_cancel: cancel,
            cancel_wait,
            id: Some(id),
            polled: false,
            watchdog: Some(watchdog),
        })
    }
    fn abort_failure(&self, error: SolenError) -> Failure {
        if self.revoked.is_cancelled() {
            Failure::Revoked
        } else if self.polled {
            Failure::Unknown
        } else {
            Failure::Denied(error)
        }
    }
    fn clear(&mut self) {
        if let Some(id) = self.id.take() {
            if let Some(cancel) = &self.call_cancel {
                cancel.abandon();
            }
            self.slot.clear_send(id);
        }
    }
}
impl Future for GuardedSend<'_> {
    type Output = Result<reqwest::Response, Failure>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.revoked_wait.as_mut().poll(cx).is_ready() || this.revoked.is_cancelled() {
            this.clear();
            return Poll::Ready(Err(Failure::Revoked));
        }
        if this.expiry_wait.as_mut().poll(cx).is_ready() {
            this.clear();
            return Poll::Ready(Err(this.abort_failure(denied("trigger_inactive"))));
        }
        if let Some(cancel) = this.call_cancel.as_ref() {
            let mut cancel_ready = cancel.cancelled();
            if !cancel_ready
                && let Some(wait) = this.cancel_wait.as_mut()
                && wait.as_mut().poll(cx).is_ready()
            {
                cancel_ready = true;
            }
            if cancel_ready {
                this.clear();
                return Poll::Ready(Err(this.abort_failure(stopped())));
            }
        }
        if let Some(gate) = this.gate
            && let Err(error) = gate()
        {
            this.clear();
            return Poll::Ready(Err(this.abort_failure(error)));
        }
        let Some(id) = this.id else {
            return Poll::Ready(Err(Failure::Revoked));
        };
        match this.slot.poll_send(id, cx) {
            Poll::Pending => {
                this.polled = true;
                Poll::Pending
            }
            Poll::Ready(Some(result)) => {
                this.id = None;
                this.polled = true;
                Poll::Ready(result.map_err(|error| {
                    if error.is_connect() {
                        Failure::Connect
                    } else {
                        Failure::Unknown
                    }
                }))
            }
            Poll::Ready(None) => {
                if let Some(cancel) = &this.call_cancel {
                    cancel.abandon();
                }
                this.id = None;
                let failure = if this.revoked.is_cancelled() || !this.polled {
                    Failure::Revoked
                } else {
                    Failure::Unknown
                };
                Poll::Ready(Err(failure))
            }
        }
    }
}
impl Drop for GuardedSend<'_> {
    fn drop(&mut self) {
        self.clear();
        if let Some(watchdog) = self.watchdog.take() {
            watchdog.abort();
        }
    }
}
impl QqOfficialChannel {
    async fn request<'a>(
        &self,
        url: &Url,
        body: &Value,
        token: Option<&SecretValue>,
        gate: Option<SendGate<'a>>,
        slot: Option<&'a Arc<PassiveTriggerSlot>>,
        cancel: Option<&'a dyn CancelTokenPort>,
    ) -> Result<Response, Failure> {
        if slot.is_some_and(|slot| slot.revoked_token().is_cancelled()) {
            return Err(Failure::Revoked);
        }
        if let Some(api) = &self.synthetic {
            if let Some(check) = gate {
                check().map_err(Failure::Denied)?;
            }
            let (status, body) = api.respond(url.path(), token.map(|_| body)).await;
            return Ok(Response {
                status,
                body,
                delay: 1,
            });
        }
        let client = self
            .network
            .build_pinned_client(url)
            .await
            .map_err(|_error| Failure::Connect)?;
        // DNS resolution can outlive the caller's preflight check; re-verify slot authorization
        // at the last boundary before any request bytes are written.
        if let Some(check) = gate {
            check().map_err(Failure::Denied)?;
        }
        let call_cancel = cancel.map(CallCancel::new);
        let mut req = if let Some(slot) = slot {
            let payload = serde_json::to_vec(body).map_err(|_error| Failure::Denied(failed()))?;
            let mut gated = GatedBody::new(payload, Arc::clone(slot), Arc::clone(&self.deps.clock));
            if let Some(call) = &call_cancel {
                gated = gated.with_cancel(call.flag());
            }
            client
                .post(url.as_str())
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(reqwest::Body::wrap(gated))
        } else {
            client.post(url.as_str()).json(body)
        };
        if let Some(t) = token {
            req = req.header(http::header::AUTHORIZATION, format!("QQBot {}", t.expose()));
        }
        let response = match slot {
            Some(slot) => {
                let send = GuardedSend::new(
                    slot,
                    gate,
                    Box::pin(req.send()),
                    Arc::clone(&self.deps.clock),
                    call_cancel,
                )?;
                send.await?
            }
            None => req.send().await.map_err(|e| {
                if e.is_connect() {
                    Failure::Connect
                } else {
                    Failure::Unknown
                }
            })?,
        };
        let status = response.status().as_u16();
        let delay = response
            .headers()
            .get(http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
            .unwrap_or(1)
            .clamp(1, 10);
        let bytes = aster_forge_http::read_reqwest_body_limited(
            response,
            self.config.max_http_response_bytes,
        )
        .await
        .map_err(|_error| Failure::Unknown)?;
        decode_response(status, delay, &bytes)
    }
    pub(super) async fn http(
        &self,
        url: &Url,
        body: &Value,
        token: Option<&SecretValue>,
    ) -> Result<Response, Failure> {
        self.http_guarded(url, body, token, None, None, None).await
    }
    pub(super) async fn http_guarded<'a>(
        &self,
        url: &Url,
        body: &Value,
        token: Option<&SecretValue>,
        gate: Option<SendGate<'a>>,
        slot: Option<&'a Arc<PassiveTriggerSlot>>,
        cancel: Option<&'a dyn CancelTokenPort>,
    ) -> Result<Response, Failure> {
        tokio::time::timeout(
            Duration::from_millis(self.config.http_timeout_ms),
            self.request(url, body, token, gate, slot, cancel),
        )
        .await
        .map_err(|_error| Failure::Unknown)?
    }
    pub(super) async fn token(&self) -> Result<IssuedToken, SolenError> {
        self.tokens
            .get(|app, secret| async move {
                let url = Url::parse(self.auth.base()).map_err(|_error| failed())?;
                let body = json!({"appId":app,"clientSecret":secret.expose()});
                self.http(&url, &body, None)
                    .await
                    .map_err(|_error| failed())?
                    .issued()
            })
            .await
    }
}

#[cfg(test)]
mod caller_cancel_frame {
    use super::super::passive_seq::Reserve;
    use super::*;
    use http_body::Body;
    use std::{
        sync::atomic::{AtomicI64, Ordering},
        task::Waker,
    };

    struct Clock(AtomicI64);
    impl TimeSource for Clock {
        fn now(&self) -> chrono::DateTime<chrono::Utc> {
            chrono::DateTime::from_timestamp(self.0.load(Ordering::SeqCst), 0).unwrap()
        }
    }
    fn cancel_flag(flag: &Arc<AtomicBool>) -> CancelFlag {
        let flag = Arc::clone(flag);
        CancelFlag::new(Arc::new(move || flag.load(Ordering::Acquire)))
    }
    fn gated() -> (GatedBody, Arc<PassiveTriggerSlot>, Arc<AtomicBool>) {
        let ch = super::super::tests::test_channel();
        let key = ch.key("official:group:g", "fixture");
        let Reserve::Ready(hook) = ch.tracker.reserve(key.clone(), 100, 160, 5, 100) else {
            panic!("reservation refused");
        };
        hook.on_admitted();
        let slot = ch.tracker.slot(&key).unwrap();
        let clock: Arc<dyn TimeSource> = Arc::new(Clock(AtomicI64::new(159)));
        let flag = Arc::new(AtomicBool::new(false));
        let body =
            GatedBody::new(vec![1, 2, 3], slot.clone(), clock).with_cancel(cancel_flag(&flag));
        (body, slot, flag)
    }
    #[test]
    fn active_frame_emits_payload() {
        let (body, slot, _flag) = gated();
        let mut body = Box::pin(body);
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready(Some(frame)) = body.as_mut().poll_frame(&mut cx) else {
            panic!("frame not ready");
        };
        assert_eq!(frame.unwrap().into_data().unwrap().as_ref(), &[1, 2, 3]);
        assert!(slot.check(159, None).is_ok());
    }
    #[test]
    fn caller_cancel_aborts_frame_without_revoking_slot() {
        let (body, slot, flag) = gated();
        flag.store(true, Ordering::Release);
        let mut body = Box::pin(body);
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready(Some(frame)) = body.as_mut().poll_frame(&mut cx) else {
            panic!("frame not ready");
        };
        assert_eq!(frame.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
        assert!(slot.check(159, None).is_ok());
        assert!(!slot.revoked_token().is_cancelled());
        assert_eq!(body.size_hint().exact(), Some(0));
        assert!(body.is_end_stream());
        assert!(matches!(
            body.as_mut().poll_frame(&mut cx),
            Poll::Ready(None)
        ));
    }
}

#[cfg(test)]
mod first_frame_gate {
    use super::super::passive_seq::Reserve;
    use super::*;
    use http_body::Body;
    use std::{
        sync::Mutex,
        sync::atomic::{AtomicI64, AtomicU64},
        task::{Wake, Waker},
    };

    struct Clock(AtomicI64);
    impl TimeSource for Clock {
        fn now(&self) -> chrono::DateTime<chrono::Utc> {
            chrono::DateTime::from_timestamp(self.0.load(Ordering::SeqCst), 0).unwrap()
        }
    }
    struct RecordingStop {
        token: CancellationToken,
        waiters: Mutex<Vec<Waker>>,
    }
    impl RecordingStop {
        fn new() -> Self {
            Self {
                token: CancellationToken::new(),
                waiters: Mutex::new(Vec::new()),
            }
        }
        fn cancel(&self) {
            self.token.cancel();
        }
        fn take_waiters(&self) -> Vec<Waker> {
            std::mem::take(&mut *self.waiters.lock().unwrap())
        }
    }
    impl CancelTokenPort for RecordingStop {
        fn is_cancelled(&self) -> bool {
            self.token.is_cancelled()
        }
        fn cancelled(&self) -> BoxFuture<'_, ()> {
            let mut wait = Box::pin(self.token.cancelled());
            let waiters = &self.waiters;
            Box::pin(std::future::poll_fn(move |cx| {
                let state = wait.as_mut().poll(cx);
                if state.is_pending() {
                    waiters.lock().unwrap().push(cx.waker().clone());
                }
                state
            }))
        }
        fn cancel_probe(&self) -> Arc<dyn Fn() -> bool + Send + Sync> {
            let token = self.token.clone();
            Arc::new(move || token.is_cancelled())
        }
    }
    struct CountingWake(AtomicU64);
    impl CountingWake {
        fn new() -> (Waker, Arc<Self>) {
            let wake = Arc::new(Self(AtomicU64::new(0)));
            (Waker::from(Arc::clone(&wake)), wake)
        }
    }
    impl Wake for CountingWake {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    struct Fixture {
        slot: Arc<PassiveTriggerSlot>,
        stop: &'static RecordingStop,
        flag: CancelFlag,
        body: Pin<Box<GatedBody>>,
        guard: Option<Pin<Box<GuardedSend<'static>>>>,
        polls: Arc<AtomicU64>,
    }
    impl Fixture {
        fn guard(&mut self) -> &mut Pin<Box<GuardedSend<'static>>> {
            self.guard.as_mut().unwrap()
        }
    }
    fn setup() -> Fixture {
        let channel = super::super::tests::test_channel();
        let key = channel.key("official:group:g", "fixture");
        let Reserve::Ready(hook) = channel.tracker.reserve(key.clone(), 100, 160, 5, 100) else {
            panic!("reservation refused");
        };
        hook.on_admitted();
        let slot = channel.tracker.slot(&key).unwrap();
        let clock: Arc<dyn TimeSource> = Arc::new(Clock(AtomicI64::new(159)));
        let stop: &'static RecordingStop = Box::leak(Box::new(RecordingStop::new()));
        let call = CallCancel::new(stop);
        let flag = call.flag();
        let body = Box::pin(
            GatedBody::new(vec![1, 2, 3], Arc::clone(&slot), Arc::clone(&clock))
                .with_cancel(flag.clone()),
        );
        let polls = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&polls);
        let send: InFlightSend = Box::pin(std::future::poll_fn(
            move |_: &mut Context<'_>| -> Poll<Result<reqwest::Response, reqwest::Error>> {
                counter.fetch_add(1, Ordering::SeqCst);
                Poll::Pending
            },
        ));
        let slot_ref: &'static Arc<PassiveTriggerSlot> = Box::leak(Box::new(Arc::clone(&slot)));
        let guard = Box::pin(
            GuardedSend::new(slot_ref, None, send, clock, Some(call))
                .ok()
                .unwrap(),
        );
        Fixture {
            slot,
            stop,
            flag,
            body,
            guard: Some(guard),
            polls,
        }
    }
    #[tokio::test]
    async fn verified_send_releases_first_frame_without_wake() {
        let mut f = setup();
        let (tx_waker, _) = CountingWake::new();
        let mut tx_cx = Context::from_waker(&tx_waker);
        for _ in 0..2 {
            assert!(f.guard().as_mut().poll(&mut tx_cx).is_pending());
        }
        assert_eq!(f.polls.load(Ordering::SeqCst), 2);
        let (body_waker, _) = CountingWake::new();
        let mut body_cx = Context::from_waker(&body_waker);
        let Poll::Ready(Some(frame)) = f.body.as_mut().poll_frame(&mut body_cx) else {
            panic!("frame not ready");
        };
        assert_eq!(frame.unwrap().into_data().unwrap().as_ref(), &[1, 2, 3]);
        assert_eq!(f.body.size_hint().exact(), Some(0));
        assert!(matches!(
            f.body.as_mut().poll_frame(&mut body_cx),
            Poll::Ready(None)
        ));
        assert!(f.slot.check(159, None).is_ok());
        assert!(!f.slot.revoked_token().is_cancelled());
    }
    #[tokio::test]
    async fn spurious_wake_does_not_cancel_or_block_first_frame() {
        let mut f = setup();
        let (tx_waker, _) = CountingWake::new();
        let mut tx_cx = Context::from_waker(&tx_waker);
        for _ in 0..2 {
            assert!(f.guard().as_mut().poll(&mut tx_cx).is_pending());
        }
        let waiters = f.stop.take_waiters();
        assert!(waiters.len() >= 2);
        for (index, waker) in waiters.into_iter().enumerate() {
            if index % 2 == 0 {
                waker.wake_by_ref();
            } else {
                waker.wake();
            }
        }
        assert!(!f.stop.is_cancelled());
        assert!(!f.flag.load(Ordering::Acquire));
        assert!(f.guard().as_mut().poll(&mut tx_cx).is_pending());
        let (body_waker, _) = CountingWake::new();
        let mut body_cx = Context::from_waker(&body_waker);
        let Poll::Ready(Some(frame)) = f.body.as_mut().poll_frame(&mut body_cx) else {
            panic!("frame not ready");
        };
        assert_eq!(frame.unwrap().into_data().unwrap().as_ref(), &[1, 2, 3]);
        assert!(f.slot.check(159, None).is_ok());
        assert!(!f.slot.revoked_token().is_cancelled());
    }
    #[tokio::test]
    async fn cancel_denies_frame_when_connection_polls_first() {
        let mut f = setup();
        let (tx_waker, _) = CountingWake::new();
        let mut tx_cx = Context::from_waker(&tx_waker);
        for _ in 0..2 {
            assert!(f.guard().as_mut().poll(&mut tx_cx).is_pending());
        }
        f.stop.cancel();
        assert!(f.stop.is_cancelled());
        let (body_waker, _) = CountingWake::new();
        let mut body_cx = Context::from_waker(&body_waker);
        // The frame refuses synchronously from the real probe even before the sender re-polls.
        let Poll::Ready(Some(frame)) = f.body.as_mut().poll_frame(&mut body_cx) else {
            panic!("frame not ready");
        };
        assert_eq!(frame.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(f.body.size_hint().exact(), Some(0));
        assert!(matches!(
            f.guard().as_mut().poll(&mut tx_cx),
            Poll::Ready(Err(_))
        ));
        assert!(f.slot.check(159, None).is_ok());
        assert!(!f.slot.revoked_token().is_cancelled());
    }
    #[tokio::test]
    async fn cancel_after_any_number_of_pending_polls_denies_frame() {
        for polls in 0_u64..=6 {
            let mut f = setup();
            let (tx_waker, _) = CountingWake::new();
            let mut tx_cx = Context::from_waker(&tx_waker);
            if polls == 0 {
                f.stop.cancel();
            }
            for _ in 0..polls {
                assert!(f.guard().as_mut().poll(&mut tx_cx).is_pending());
            }
            if polls > 0 {
                f.stop.cancel();
            }
            let (body_waker, _) = CountingWake::new();
            let mut body_cx = Context::from_waker(&body_waker);
            let Poll::Ready(Some(frame)) = f.body.as_mut().poll_frame(&mut body_cx) else {
                panic!("frame not ready");
            };
            assert!(frame.is_err());
            assert!(matches!(
                f.guard().as_mut().poll(&mut tx_cx),
                Poll::Ready(Err(_))
            ));
            assert!(f.slot.check(159, None).is_ok());
            assert!(!f.slot.revoked_token().is_cancelled());
        }
    }
    #[tokio::test]
    async fn dropping_guard_without_cancel_abandons_first_frame() {
        let mut f = setup();
        let (tx_waker, _) = CountingWake::new();
        let mut tx_cx = Context::from_waker(&tx_waker);
        assert!(f.guard().as_mut().poll(&mut tx_cx).is_pending());
        drop(f.guard.take());
        let (body_waker, _) = CountingWake::new();
        let mut body_cx = Context::from_waker(&body_waker);
        let Poll::Ready(Some(frame)) = f.body.as_mut().poll_frame(&mut body_cx) else {
            panic!("frame not ready");
        };
        assert_eq!(frame.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
        assert!(f.slot.check(159, None).is_ok());
    }
}

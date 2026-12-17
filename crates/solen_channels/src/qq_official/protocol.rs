//! QQ wire envelopes and credential-scoped HTTPS exchange.
use super::{QqOfficialChannel, denied, failed, passive_seq::Reserve};
use crate::{
    endpoint_policy::{CustomEndpoints, Endpoint, Purpose},
    token_cache::IssuedToken,
};
use serde_json::{Value, json};
use solen_core::{
    channel::{ChannelKind, ConversationKey},
    config::QqOfficialConfig,
    content::ContentBlock,
    error::SolenError,
    policy::ChatVisibility,
    ports::{
        DeferredEnrichment, InboundAdmissionOutcome as Admission, InboundMessage, SecretValue,
        WebhookAdmissionRequest, WebhookHttpStatus as Status, WebhookResponse,
    },
};
use std::time::Duration;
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
impl QqOfficialChannel {
    async fn request(
        &self,
        url: &Url,
        body: &Value,
        token: Option<&SecretValue>,
        gate: Option<SendGate<'_>>,
        revoked: Option<&CancellationToken>,
    ) -> Result<Response, Failure> {
        if revoked.is_some_and(CancellationToken::is_cancelled) {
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
        let mut req = client.post(url.as_str()).json(body);
        if let Some(t) = token {
            req = req.header(http::header::AUTHORIZATION, format!("QQBot {}", t.expose()));
        }
        let sent = req.send();
        let response = match revoked {
            // Revocation can arrive after the synchronous gate but before the first byte is
            // written; cancel the exchange instead of letting connect/write outlive the slot.
            Some(token) => tokio::select! {
                biased;
                () = token.cancelled() => return Err(Failure::Revoked),
                response = sent => response,
            },
            None => sent.await,
        };
        let response = response.map_err(|e| {
            if e.is_connect() {
                Failure::Connect
            } else {
                Failure::Unknown
            }
        })?;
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
        self.http_guarded(url, body, token, None, None).await
    }
    pub(super) async fn http_guarded(
        &self,
        url: &Url,
        body: &Value,
        token: Option<&SecretValue>,
        gate: Option<SendGate<'_>>,
        revoked: Option<&CancellationToken>,
    ) -> Result<Response, Failure> {
        tokio::time::timeout(
            Duration::from_millis(self.config.http_timeout_ms),
            self.request(url, body, token, gate, revoked),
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

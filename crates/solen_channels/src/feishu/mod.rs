//! Feishu v2 callback, actor-side enrichment and conversation-bound delivery.
mod crypto;
pub mod pbbp2;
mod protocol;
mod replay;
#[cfg(test)]
mod tests;
pub mod ws;
use crate::{
    ImageFetchError, ImageFetchPort, ImageFetcher, cancelled,
    endpoint_policy::{Endpoint, Purpose},
    media::GlobalMediaBudget,
    read_now_unix, split_markdown_safe,
    token_cache::{IssuedToken, SingleflightTokenCache},
};
use aster_forge_utils::time::TimeSource;
use protocol::{Binding, safe};
use replay::NonceReplayCache;
use serde_json::{Value, json};
use solen_core::{
    channel::ChannelKind,
    config::{FeishuConfig, FeishuConnectionMode},
    content::{BoundedImage, ContentBlock},
    error::{ErrorKind, SolenError},
    ports::{
        AdmissionCommitHook, BoxFuture, CancelTokenPort, ChannelOutboundPort, DeliveryStatus,
        EnrichmentOutcome, EnrichmentPolicyPort, EnrichmentRequest,
        InboundAdmissionOutcome as Admission, InboundDispatchPort, InboundEnrichmentPort,
        OutboundDeliveryReceipt as Receipt, OutboundMessage, ReadinessProbe, SecretStore,
        SecretValue, VisionCapability, WebhookHeaderSpec, WebhookHttpStatus as Status,
        WebhookIngressPort, WebhookRequest, WebhookResponse,
    },
};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};
use url::Url;

/// In-process transport for synthetic integration fixtures. No endpoint override is exposed.
#[doc(hidden)]
#[cfg(any(test, feature = "test-support"))]
pub trait SyntheticApi: ImageFetchPort {
    #[cfg(any(test, feature = "test-support"))]
    fn discovery_port(&self) -> Option<u16> {
        None
    }
    /// Simulate a Feishu API response for a validated relative path.
    fn respond<'a>(
        &'a self,
        path: &'a str,
        body: Option<&'a Value>,
        token: Option<&'a SecretValue>,
    ) -> BoxFuture<'a, Result<(http::StatusCode, Value), SolenError>>;
}

/// Shared services provided by the composition root.
pub struct FeishuDeps {
    /// Live secrets, never captured at configuration load time.
    pub secrets: Arc<dyn SecretStore>,
    /// Wall time for signed callback windows, nonce replay checks and WS jitter seeding.
    pub clock: Arc<dyn TimeSource>,
    /// Bounded admission port.
    pub ingress: Arc<dyn InboundDispatchPort>,
    /// Actor-only media transport.
    pub images: Arc<dyn ImageFetchPort>,
    /// Shared across platform adapters.
    pub budget: GlobalMediaBudget,
}
type Bindings = Arc<Mutex<VecDeque<(String, String, Binding)>>>;
struct Commit(Bindings, String, String, Binding);
impl AdmissionCommitHook for Commit {
    fn on_admitted(&self) {
        if let Ok(mut list) = self.0.lock() {
            if list.len() >= 4096 {
                list.pop_front();
            }
            list.push_back((self.1.clone(), self.2.clone(), self.3.clone()));
        }
    }
}
/// Webhook authentication never needs a platform API call.
pub struct FeishuChannel {
    config: FeishuConfig,
    deps: FeishuDeps,
    endpoint: Endpoint,
    network: ImageFetcher,
    #[cfg(any(test, feature = "test-support"))]
    synthetic: Option<Arc<dyn SyntheticApi>>,
    tokens: SingleflightTokenCache,
    nonces: NonceReplayCache,
    bindings: Bindings,
    monotonic: Arc<dyn solen_core::ports::MonotonicClock>,
    challenge_debt_until: Mutex<Duration>,
    bot: Mutex<Option<(String, Duration)>>,
}
fn denied() -> SolenError {
    SolenError::PolicyDenied {
        component: "feishu",
        reason: "invalid_binding_or_config",
    }
}
fn failed() -> SolenError {
    SolenError::Transient {
        component: "feishu",
        detail: "upstream unavailable".into(),
    }
}
fn stopped() -> SolenError {
    SolenError::Cancelled {
        component: "feishu",
    }
}
async fn enrichment_policy_current(
    policy: Option<&dyn EnrichmentPolicyPort>,
) -> Result<bool, SolenError> {
    match policy {
        Some(policy) => policy.is_current().await,
        None => Ok(true),
    }
}
// Every authenticated HTTP attempt is preceded by this check after token acquisition so a
// policy change committed while waiting for a token or between retries aborts before side effects.
async fn ensure_enrichment_policy_current(
    policy: Option<&dyn EnrichmentPolicyPort>,
) -> Result<(), SolenError> {
    if enrichment_policy_current(policy).await? {
        Ok(())
    } else {
        Err(stopped())
    }
}
enum FetchFailure {
    Unavailable(&'static str),
    Aborted(SolenError),
}
fn ok(msg: &str) -> WebhookResponse {
    WebhookResponse {
        status: Status::Ok,
        body: json!({"code":0,"msg":msg}).to_string(),
    }
}
fn failure(status: Status) -> WebhookResponse {
    WebhookResponse {
        status,
        body: if status == Status::Unauthorized {
            r#"{"error":"unauthorized"}"#.into()
        } else {
            r#"{"error":"request_failed"}"#.into()
        },
    }
}
struct Verified {
    payload: Value,
    nonce: Option<(i64, String)>,
}
/// Transport-independent verdict for an admitted `Feishu` event payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventVerdict {
    /// Persistent dedup recorded the event and the engine mailbox accepted it.
    Accepted,
    /// Event or one of its atomic alias keys was already admitted.
    Duplicate,
    /// Valid event intentionally ignored (non-message type, filtered sender, or policy denial).
    Ignored {
        /// Stable machine-readable reason shared with the HTTP `msg` reply.
        reason: &'static str,
    },
}
impl EventVerdict {
    /// Reply label shared by the webhook JSON body and the long-connection ACK payload.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Duplicate => "duplicate",
            Self::Ignored { reason } => reason,
        }
    }
}
/// Transport-independent admission failure; callers map it to `400` or retryable `5xx`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventRejection {
    /// Structurally invalid event payload (`400` on the webhook transport).
    Malformed,
    /// Mailbox busy, engine closing, storage failure, or caller-enforced timeout (`5xx`/ACK `500`).
    Retryable,
}
impl FeishuChannel {
    /// # Errors
    /// Rejects missing app credentials, ambiguous verification modes or untrusted endpoints.
    pub fn new(config: FeishuConfig, deps: FeishuDeps) -> Result<Self, SolenError> {
        Self::new_with_monotonic_clock(
            config,
            deps,
            Arc::new(solen_core::ports::SystemMonotonicClock::new()),
        )
    }

    /// Uses elapsed time for local limits and cache lifetimes, not webhook replay validation.
    ///
    /// # Errors
    /// Returns the same configuration errors as [`Self::new`].
    pub fn new_with_monotonic_clock(
        config: FeishuConfig,
        deps: FeishuDeps,
        monotonic: Arc<dyn solen_core::ports::MonotonicClock>,
    ) -> Result<Self, SolenError> {
        let endpoint = Endpoint::parse(
            &config.api_base,
            Purpose::Feishu,
            crate::endpoint_policy::CustomEndpoints(config.allow_custom_endpoints),
        )?;
        let app = config
            .app_id
            .clone()
            .filter(|id| safe(id))
            .ok_or_else(denied)?;
        let reference = config
            .app_secret_ref
            .clone()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(denied)?;
        // Long-connection mode authenticates through app credentials; webhook verification
        // material stays optional and is never consulted by the WS transport.
        let webhook_credentials = config.mode == FeishuConnectionMode::LongConnection
            || (config.encrypt_key_ref.is_some() != config.allow_unencrypted_verification_token
                && (config.encrypt_key_ref.is_some() || config.verification_token_ref.is_some()));
        if !webhook_credentials || config.bot_open_id.as_ref().is_some_and(|id| !safe(id)) {
            return Err(denied());
        }
        let tokens = SingleflightTokenCache::new(
            (ChannelKind::Feishu, app, endpoint.base().to_owned()),
            reference,
            deps.secrets.clone(),
            monotonic.clone(),
        );
        Ok(Self {
            config,
            deps,
            endpoint,
            network: ImageFetcher::new(),
            #[cfg(any(test, feature = "test-support"))]
            synthetic: None,
            tokens,
            nonces: NonceReplayCache::default(),
            bindings: Bindings::default(),
            monotonic,
            challenge_debt_until: Mutex::default(),
            bot: Mutex::default(),
        })
    }
    /// Substitute in-memory services only after all production configuration checks.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-support"))]
    pub fn use_synthetic_api(&mut self, api: Arc<dyn SyntheticApi>) {
        self.deps.images = api.clone();
        self.synthetic = Some(api);
    }
    fn now(&self) -> i64 {
        read_now_unix(self.deps.clock.as_ref())
    }
    fn take_challenge(&self) -> Result<(), Status> {
        let mut until = self
            .challenge_debt_until
            .lock()
            .map_err(|_error| Status::Unauthorized)?;
        let now = self.monotonic.now_monotonic();
        // Five challenges per burst, one slot per six seconds. Denials must not postpone refill.
        let next = now
            .max(*until)
            .checked_add(Duration::from_secs(6))
            .ok_or(Status::TooManyRequests)?;
        if next.saturating_sub(now) > Duration::from_secs(30) {
            return Err(Status::TooManyRequests);
        }
        *until = next;
        Ok(())
    }
    async fn resolve(&self, name: &str) -> Result<SecretValue, Status> {
        self.deps
            .secrets
            .resolve(name)
            .await
            .ok()
            .flatten()
            .filter(|s| !s.expose().trim().is_empty() && !s.expose().chars().any(char::is_control))
            .ok_or(Status::Unauthorized)
    }
    async fn authenticate(&self, r: WebhookRequest<'_>) -> Result<Verified, Status> {
        let outer = crypto::object(r.body).ok_or(Status::BadRequest)?;
        let unauthorized = Status::Unauthorized;
        let mut nonce = None;
        let mut unsigned = false;
        let payload = if let Some(reference) = &self.config.encrypt_key_ref {
            let signed = match (r.signature, r.timestamp, r.nonce) {
                (None, None, None) => {
                    self.take_challenge()?;
                    unsigned = true;
                    None
                }
                (Some(sig), Some(ts), Some(n))
                    if !n.trim().is_empty()
                        && n.len() <= 256
                        && ts.bytes().all(|c| c.is_ascii_digit()) =>
                {
                    Some((sig, ts, n))
                }
                _ => return Err(unauthorized),
            };
            let key = self.resolve(reference).await?;
            if let Some((sig, ts, n)) = signed {
                let timestamp = ts.parse::<i64>().map_err(|_error| unauthorized)?;
                if timestamp.abs_diff(self.now()) > self.config.replay_window_secs
                    || !crypto::verify(ts, n, key.expose(), r.body, sig)
                {
                    return Err(unauthorized);
                }
                nonce = Some((timestamp, n.to_owned()));
            }
            if outer.as_object().is_none_or(|obj| obj.len() != 1) {
                return Err(unauthorized);
            }
            let cipher = outer
                .get("encrypt")
                .and_then(Value::as_str)
                .ok_or(unauthorized)?;
            crypto::decrypt(key.expose(), cipher).ok_or(unauthorized)?
        } else {
            if outer.get("encrypt").is_some() {
                return Err(Status::BadRequest);
            }
            outer
        };
        let challenge = payload.get("type").and_then(Value::as_str) == Some("url_verification");
        if unsigned && !challenge || payload.get("encrypt").is_some() {
            return Err(unauthorized);
        }
        if self.config.encrypt_key_ref.is_none()
            || challenge && (unsigned || self.config.verification_token_ref.is_some())
        {
            let token = self
                .resolve(
                    self.config
                        .verification_token_ref
                        .as_deref()
                        .ok_or(unauthorized)?,
                )
                .await?;
            let path = if challenge { "/token" } else { "/header/token" };
            if !crypto::token_matches(
                token.expose(),
                payload.pointer(path).and_then(Value::as_str),
            ) || r.auxiliary.is_some() && !crypto::token_matches(token.expose(), r.auxiliary)
            {
                return Err(unauthorized);
            }
        }
        if challenge {
            let value = payload
                .get("challenge")
                .and_then(Value::as_str)
                .filter(|s| (1..=256).contains(&s.len()) && !s.chars().any(char::is_control))
                .ok_or(unauthorized)?;
            return Ok(Verified {
                payload: json!({"challenge":value}),
                nonce: None,
            });
        }
        if !self.matches_application(&payload) {
            return Err(unauthorized);
        }
        Ok(Verified { payload, nonce })
    }
    async fn receive(&self, r: WebhookRequest<'_>) -> Result<WebhookResponse, Status> {
        if r.body.len() > self.config.max_webhook_body_bytes {
            return Err(Status::BadRequest);
        }
        let deadline = Duration::from_millis(self.config.challenge_deadline_ms.min(800));
        let Verified { payload, nonce } = tokio::time::timeout(deadline, self.authenticate(r))
            .await
            .map_err(|_error| Status::Unauthorized)??;
        if payload.get("schema").is_none() {
            return Ok(WebhookResponse {
                status: Status::Ok,
                body: payload.to_string(),
            });
        }
        let ticket = if let Some(key) = nonce {
            let Some(ticket) = self
                .nonces
                .enter(key, r.body, self.now(), self.config.replay_window_secs)
                .await?
            else {
                return Ok(ok("duplicate"));
            };
            Some(ticket)
        } else {
            None
        };
        let msg = match self.admit_event(&payload).await {
            Ok(verdict) => verdict.label(),
            Err(EventRejection::Malformed) => return Err(Status::BadRequest),
            Err(EventRejection::Retryable) => return Err(Status::ServiceUnavailable),
        };
        if let Some(ticket) = ticket {
            ticket.accept();
        }
        Ok(ok(msg))
    }
    fn resolved_bot(&self) -> Option<String> {
        self.config.bot_open_id.clone().or_else(|| {
            self.bot
                .lock()
                .ok()?
                .as_ref()
                .filter(|(_, until)| self.monotonic.now_monotonic() < *until)
                .map(|(id, _)| id.clone())
        })
    }
    /// Shared transport-independent event admission used by webhook callbacks and the
    /// long-connection transport: parse `payload`, register the binding commit hook, and
    /// delegate dedup and mailbox enqueue to [`InboundDispatchPort::admit_webhook`].
    ///
    /// Callers authenticate first, wrap this call in their own deadline (mapping a timeout to
    /// [`EventRejection::Retryable`]), and retry only transient failures.
    ///
    /// # Errors
    /// Returns [`EventRejection::Malformed`] for a payload missing its message id and
    /// [`EventRejection::Retryable`] for busy, closing, storage or internal failures.
    pub async fn admit_event(&self, payload: &Value) -> Result<EventVerdict, EventRejection> {
        let bot = self.resolved_bot();
        let (mut req, binding) =
            match protocol::inbound(payload, bot.as_deref(), self.config.max_images_per_message) {
                Ok(pair) => pair,
                Err(reason) => return Ok(EventVerdict::Ignored { reason }),
            };
        let Some(msg_id) = req.message.platform_msg_id.clone() else {
            return Err(EventRejection::Malformed);
        };
        req.on_admitted = Some(Arc::new(Commit(
            self.bindings.clone(),
            req.message.conversation_key.as_str().to_owned(),
            msg_id,
            binding,
        )));
        match self.deps.ingress.admit_webhook(req).await {
            Ok(Admission::Accepted) => Ok(EventVerdict::Accepted),
            Ok(Admission::Duplicate) => Ok(EventVerdict::Duplicate),
            Ok(Admission::Ignored { .. }) => Ok(EventVerdict::Ignored { reason: "ignored" }),
            Ok(Admission::Busy { .. } | Admission::Closing) | Err(_) => {
                Err(EventRejection::Retryable)
            }
        }
    }
    fn matches_application(&self, payload: &Value) -> bool {
        payload.get("schema").and_then(Value::as_str) == Some("2.0")
            && payload.pointer("/header/app_id").and_then(Value::as_str)
                == self.config.app_id.as_deref()
    }
    fn binding(&self, key: &str, id: &str) -> Result<Binding, SolenError> {
        self.bindings
            .lock()
            .ok()
            .and_then(|list| {
                list.iter()
                    .rev()
                    .find(|(k, m, _)| k == key && m == id)
                    .map(|(_, _, b)| b.clone())
            })
            .ok_or_else(denied)
    }
    async fn request(
        &self,
        path: &str,
        body: Option<&Value>,
        token: Option<&SecretValue>,
    ) -> Result<(http::StatusCode, Value), SolenError> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(api) = &self.synthetic {
            return api.respond(path, body, token).await;
        }
        let url =
            Url::parse(&format!("{}{path}", self.endpoint.base())).map_err(|_error| denied())?;
        let client = self
            .network
            .build_pinned_client(&url)
            .await
            .map_err(|_error| failed())?;
        let mut req = if let Some(value) = body {
            client.post(url.as_str()).json(value)
        } else {
            client.get(url.as_str())
        };
        if let Some(t) = token {
            req = req.bearer_auth(t.expose());
        }
        let response = req.send().await.map_err(|_error| failed())?;
        let status = response.status();
        if status.is_redirection() {
            return Err(denied());
        }
        if status == http::StatusCode::UNAUTHORIZED
            || status == http::StatusCode::TOO_MANY_REQUESTS
            || status.is_server_error()
        {
            return Ok((status, Value::Null));
        }
        let bytes = aster_forge_http::read_reqwest_body_limited(
            response,
            self.config.max_http_response_bytes,
        )
        .await
        .map_err(|_error| failed())?;
        Ok((status, crypto::object(&bytes).ok_or_else(failed)?))
    }
    async fn http(
        &self,
        path: &str,
        body: Option<&Value>,
        token: Option<&SecretValue>,
    ) -> Result<(http::StatusCode, Value), SolenError> {
        tokio::time::timeout(
            Duration::from_millis(self.config.http_timeout_ms.min(60_000)),
            self.request(path, body, token),
        )
        .await
        .map_err(|_error| failed())?
    }
    async fn token(&self) -> Result<IssuedToken, SolenError> {
        self.tokens
            .get(|app, secret| async move {
                let body = json!({"app_id":app,"app_secret":secret.expose()});
                let (status, v) = self
                    .http(
                        "/open-apis/auth/v3/tenant_access_token/internal",
                        Some(&body),
                        None,
                    )
                    .await?;
                if !status.is_success() || v.get("code").and_then(Value::as_i64) != Some(0) {
                    return Err(failed());
                }
                Ok((
                    SecretValue::new(
                        v.get("tenant_access_token")
                            .and_then(Value::as_str)
                            .ok_or_else(failed)?,
                    ),
                    v.get("expire").and_then(Value::as_u64).ok_or_else(failed)?,
                ))
            })
            .await
    }
    async fn api(&self, path: &str, body: Option<&Value>) -> Result<Value, SolenError> {
        self.api_with_policy(path, body, None).await
    }
    async fn api_with_policy(
        &self,
        path: &str,
        body: Option<&Value>,
        policy: Option<&dyn EnrichmentPolicyPort>,
    ) -> Result<Value, SolenError> {
        let mut refreshed = false;
        let mut retried = false;
        loop {
            let token = self.token().await?;
            ensure_enrichment_policy_current(policy).await?;
            let (status, v) = self.http(path, body, Some(&token.value)).await?;
            let code = v.get("code").and_then(Value::as_i64);
            if !refreshed
                && (status == http::StatusCode::UNAUTHORIZED
                    || matches!(code, Some(99_991_663 | 99_991_665)))
            {
                self.tokens.invalidate_generation(token.generation);
                refreshed = true;
                continue;
            }
            if !retried
                && body.is_some()
                && (status == http::StatusCode::TOO_MANY_REQUESTS || status.is_server_error())
            {
                retried = true;
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
            if !status.is_success() || code != Some(0) {
                return Err(denied());
            }
            return Ok(v);
        }
    }
    /// Refresh the optional mention identity outside the callback path.
    /// # Errors
    /// Unavailable or invalid bot information leaves group mentions fail-closed.
    pub async fn refresh_bot(
        &self,
        cancel: Option<&dyn CancelTokenPort>,
    ) -> Result<(), SolenError> {
        if self.config.bot_open_id.is_some() {
            return Ok(());
        }
        let value = tokio::select! {biased;()=cancelled(cancel)=>return Err(stopped()),v=tokio::time::timeout(Duration::from_millis(1500),self.api("/open-apis/bot/v3/info",None))=>v.map_err(|_error|failed())??};
        let id = value
            .pointer("/bot/open_id")
            .and_then(Value::as_str)
            .filter(|s| safe(s))
            .ok_or_else(failed)?;
        let mut bot = self.bot.lock().map_err(|_error| failed())?;
        let until = self
            .monotonic
            .now_monotonic()
            .checked_add(Duration::from_mins(30))
            .ok_or_else(failed)?;
        *bot = Some((id.to_owned(), until));
        Ok(())
    }
    async fn fetch(
        &self,
        mid: &str,
        key: &str,
        limit: usize,
        cancel: Option<&dyn CancelTokenPort>,
        policy: Option<&dyn EnrichmentPolicyPort>,
    ) -> Result<BoundedImage, FetchFailure> {
        let base = self.endpoint.base();
        let url = format!("{base}/open-apis/im/v1/messages/{mid}/resources/{key}?type=image");
        for attempt in 0..=1 {
            let token = self
                .token()
                .await
                .map_err(|_error| FetchFailure::Unavailable("unavailable"))?;
            // Recheck after every token acquisition, including the 401 retry, so a policy change
            // committed while waiting for a token blocks the download before it starts.
            ensure_enrichment_policy_current(policy)
                .await
                .map_err(FetchFailure::Aborted)?;
            match self
                .deps
                .images
                .fetch_image_with_bearer(&url, base, &token.value, limit, cancel)
                .await
            {
                Err(ImageFetchError::HttpStatus { status: 401 }) if attempt == 0 => {
                    self.tokens.invalidate_generation(token.generation);
                }
                Err(error) => {
                    return Err(FetchFailure::Unavailable(error.safe_degrade_reason()));
                }
                Ok(image) => return Ok(image),
            }
        }
        Err(FetchFailure::Unavailable("unavailable"))
    }
    async fn enrich_inner(
        &self,
        request: EnrichmentRequest,
        cancel: Option<&dyn CancelTokenPort>,
    ) -> Result<EnrichmentOutcome, SolenError> {
        let EnrichmentRequest {
            spec,
            vision,
            max_total_media_bytes,
            policy,
        } = request;
        let mid = &spec.platform_msg_id;
        let binding = self.binding(spec.conversation_key.as_str(), mid)?;
        if spec.channel != ChannelKind::Feishu
            || spec.quote_message_id != binding.quote
            || !spec.image_locators.is_empty() && spec.image_locators != binding.images
        {
            return Err(denied());
        }
        let mut out = EnrichmentOutcome::default();
        if let Some(parent) = spec.quote_message_id {
            let preview = if self.config.fetch_quote_context {
                match self
                    .api_with_policy(
                        &format!("/open-apis/im/v1/messages/{parent}"),
                        None,
                        policy.as_deref(),
                    )
                    .await
                {
                    Ok(v) => {
                        let preview = protocol::preview(&v, &parent, &binding.chat);
                        if preview.is_none() {
                            aster_forge_logging::debug!(
                                event = "feishu_quote_preview_unavailable",
                                "quote preview omitted: missing, deleted, foreign-chat or unsupported content"
                            );
                        }
                        preview
                    }
                    Err(err) if err.kind() == ErrorKind::Cancelled => return Err(err),
                    Err(err) => {
                        aster_forge_logging::warn!(
                            event = "feishu_quote_preview_failed",
                            error_kind = err.kind().as_str(),
                            "quote preview fetch failed; continuing without preview"
                        );
                        None
                    }
                }
            } else {
                None
            };
            out.quote = Some(ContentBlock::QuoteRef {
                quoted_message_id: parent,
                preview,
            });
        }
        let mut lease = self.deps.budget.begin_turn(max_total_media_bytes);
        for key in spec.image_locators {
            // Each download is a separate side effect; fetch rechecks policy after every token
            // acquisition, so a stale policy aborts the whole enrichment before downloading.
            let reason = if vision != VisionCapability::Supported {
                "model_no_vision"
            } else if let Some(reservation) = lease.reserve(self.config.max_image_bytes) {
                match self
                    .fetch(mid, &key, reservation.limit(), cancel, policy.as_deref())
                    .await
                {
                    Ok(image) => {
                        let len = image.bytes().len();
                        reservation.commit(len).ok_or_else(denied)?;
                        out.media_bytes_held = out.media_bytes_held.saturating_add(len);
                        out.image_blocks.push(ContentBlock::Image { image });
                        continue;
                    }
                    Err(FetchFailure::Aborted(err)) => return Err(err),
                    Err(FetchFailure::Unavailable(reason)) => reason,
                }
            } else {
                "media_budget_exhausted"
            };
            out.image_blocks.push(ContentBlock::Text {
                text: format!("[image omitted: {reason}]"),
            });
        }
        Ok(out)
    }
    async fn deliver(
        &self,
        msg: &OutboundMessage,
        cancel: Option<&dyn CancelTokenPort>,
        on_confirmed: &mut (dyn FnMut() + Send),
    ) -> Result<Receipt, SolenError> {
        let key = msg.conversation_key.as_str();
        let (kind, target) = if let Some(id) = key.strip_prefix("feishu:group:") {
            ("chat_id", id)
        } else {
            (
                "open_id",
                key.strip_prefix("feishu:dm:").ok_or_else(denied)?,
            )
        };
        if !safe(target) {
            return Err(denied());
        }
        let reply = msg
            .reply_to_message_id
            .as_deref()
            .map(|id| {
                self.binding(key, id)
                    .map(|binding| (id, binding.in_thread || binding.root.is_some()))
            })
            .transpose()?;
        let text = msg
            .blocks
            .iter()
            .filter_map(|b| {
                if let ContentBlock::Text { text } = b {
                    Some(text.as_str())
                } else {
                    None
                }
            })
            .collect::<String>();
        if text.is_empty() {
            return Err(denied());
        }
        let mut receipt = Receipt {
            status: DeliveryStatus::Delivered,
            primary_message_id: None,
            message_ids: Vec::new(),
            delivered_text: String::new(),
        };
        for (index, chunk) in split_markdown_safe(&text, self.config.max_outbound_chars)
            .into_iter()
            .enumerate()
        {
            let mut body = json!({"msg_type":"text","content":json!({"text":chunk}).to_string(),"uuid":uuid::Uuid::new_v4().to_string()});
            let fields = body.as_object_mut().ok_or_else(denied)?;
            let path = if let Some((id, thread)) = reply.filter(|(_, thread)| index == 0 || *thread)
            {
                fields.insert("reply_in_thread".into(), thread.into());
                format!("/open-apis/im/v1/messages/{id}/reply")
            } else {
                fields.insert("receive_id".into(), target.into());
                format!("/open-apis/im/v1/messages?receive_id_type={kind}")
            };
            let result = tokio::select! {biased;()=cancelled(cancel)=>Err(stopped()),v=self.api(&path,Some(&body))=>v};
            match result.and_then(|v| {
                v.pointer("/data/message_id")
                    .and_then(Value::as_str)
                    .filter(|s| safe(s))
                    .map(str::to_owned)
                    .ok_or_else(failed)
            }) {
                Ok(id) => {
                    on_confirmed();
                    receipt.primary_message_id.get_or_insert_with(|| id.clone());
                    receipt.message_ids.push(id);
                    receipt.delivered_text.push_str(&chunk);
                }
                Err(error) => {
                    if receipt.message_ids.is_empty() && !error.is_retryable() {
                        return Err(error);
                    }
                    receipt.status = if error.is_retryable() {
                        DeliveryStatus::Uncertain
                    } else {
                        DeliveryStatus::PartialDelivered
                    };
                    break;
                }
            }
        }
        Ok(receipt)
    }
}
impl ReadinessProbe for FeishuChannel {
    fn component_name(&self) -> &'static str {
        "channel.feishu"
    }
    fn is_ready(&self) -> bool {
        self.config.enabled
    }
}
impl WebhookIngressPort for FeishuChannel {
    fn channel_kind(&self) -> ChannelKind {
        ChannelKind::Feishu
    }
    fn mount_path(&self) -> &str {
        &self.config.webhook_path
    }
    fn max_body_bytes(&self) -> usize {
        self.config.max_webhook_body_bytes
    }
    fn request_deadline_ms(&self) -> u64 {
        self.config.webhook_deadline_ms
    }
    fn header_spec(&self) -> WebhookHeaderSpec {
        WebhookHeaderSpec {
            signature: "x-lark-signature",
            timestamp: "x-lark-request-timestamp",
            nonce: Some("x-lark-request-nonce"),
            auxiliary: Some("x-lark-verification-token"),
        }
    }
    fn handle_webhook<'a>(
        &'a self,
        r: WebhookRequest<'a>,
    ) -> BoxFuture<'a, Result<WebhookResponse, SolenError>> {
        Box::pin(async move { Ok(self.receive(r).await.unwrap_or_else(failure)) })
    }
}
impl InboundEnrichmentPort for FeishuChannel {
    fn channel_kind(&self) -> ChannelKind {
        ChannelKind::Feishu
    }
    fn enrich<'a>(
        &'a self,
        request: EnrichmentRequest,
        cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<EnrichmentOutcome, SolenError>> {
        Box::pin(async move {
            tokio::select! {biased;()=cancelled(cancel)=>Err(stopped()),v=tokio::time::timeout(Duration::from_millis(self.config.enrichment_timeout_ms.min(15_000)),self.enrich_inner(request,cancel))=>v.map_err(|_error|failed())?}
        })
    }
}
impl ChannelOutboundPort for FeishuChannel {
    fn channel_kind(&self) -> ChannelKind {
        ChannelKind::Feishu
    }
    fn send_with_receipt<'a>(
        &'a self,
        msg: &'a OutboundMessage,
        cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<Receipt, SolenError>> {
        Box::pin(async move { self.deliver(msg, cancel, &mut || {}).await })
    }
    fn send_with_confirmations<'a>(
        &'a self,
        msg: &'a OutboundMessage,
        cancel: Option<&'a dyn CancelTokenPort>,
        on_confirmed: &'a mut (dyn FnMut() + Send),
    ) -> BoxFuture<'a, Result<Receipt, SolenError>> {
        Box::pin(self.deliver(msg, cancel, on_confirmed))
    }
    fn send<'a>(
        &'a self,
        msg: &'a OutboundMessage,
    ) -> BoxFuture<'a, Result<Option<String>, SolenError>> {
        Box::pin(async move {
            let receipt = self.deliver(msg, None, &mut || {}).await?;
            if receipt.status != DeliveryStatus::Delivered {
                return Err(failed());
            }
            Ok(receipt.primary_message_id)
        })
    }
}

#[cfg(test)]
mod ingress_tests;

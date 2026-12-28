//! QQ Official webhook and passive-only delivery.
mod crypto;
mod delivery;
mod passive_seq;
mod protocol;
#[cfg(test)]
mod tests;
use crate::{
    ImageFetchPort, ImageFetcher, cancelled, endpoint_policy::Endpoint, media::GlobalMediaBudget,
    read_now_unix, token_cache::SingleflightTokenCache,
};
use aster_forge_utils::time::TimeSource;
use passive_seq::PassiveSeqTracker;
use serde_json::Value;
use solen_core::{
    channel::ChannelKind,
    config::QqOfficialConfig,
    content::ContentBlock,
    error::SolenError,
    ports::{
        BoxFuture, CancelTokenPort, EnrichmentOutcome, EnrichmentRequest, InboundDispatchPort,
        InboundEnrichmentPort, ReadinessProbe, RevocationStore, SecretStore, VisionCapability,
        WebhookHeaderSpec, WebhookHttpStatus as Status, WebhookIngressPort, WebhookRequest,
        WebhookResponse,
    },
};
use std::{sync::Arc, time::Duration};

/// In-process integration transport. Cannot change the production endpoint policy.
#[doc(hidden)]
#[cfg(any(test, feature = "test-support"))]
pub trait SyntheticApi: ImageFetchPort {
    fn respond<'a>(
        &'a self,
        path: &'a str,
        message: Option<&'a Value>,
    ) -> BoxFuture<'a, (u16, Value)>;
}

/// Services shared with the actor and other adapters.
pub struct QqOfficialDeps {
    /// Live credential lookup.
    pub secrets: Arc<dyn SecretStore>,
    /// Signature and event clock.
    pub clock: Arc<dyn TimeSource>,
    /// Atomic deduplication and mailbox admission.
    pub ingress: Arc<dyn InboundDispatchPort>,
    /// Actor-side image fetches only.
    pub images: Arc<dyn ImageFetchPort>,
    /// Shared memory ceiling.
    pub budget: GlobalMediaBudget,
    /// Durable monotonic conversation revocation watermarks.
    pub revocations: Arc<dyn RevocationStore>,
}
/// A single application identity, token generation and authorization namespace.
pub struct QqOfficialChannel {
    config: QqOfficialConfig,
    deps: QqOfficialDeps,
    app: String,
    reference: String,
    auth: Endpoint,
    api: Endpoint,
    #[cfg(any(test, feature = "test-support"))]
    synthetic: Option<Arc<dyn SyntheticApi>>,
    network: ImageFetcher,
    tokens: SingleflightTokenCache,
    tracker: PassiveSeqTracker,
    hydration: tokio::sync::Mutex<()>,
}
fn denied(reason: &'static str) -> SolenError {
    SolenError::PolicyDenied {
        component: "channels",
        reason,
    }
}
fn stopped() -> SolenError {
    SolenError::Cancelled {
        component: "qq_official",
    }
}
fn failed() -> SolenError {
    SolenError::Transient {
        component: "qq_official",
        detail: "upstream unavailable".into(),
    }
}
impl QqOfficialChannel {
    /// # Errors
    /// Rejects missing identity, unsafe endpoints and invalid authorization limits.
    pub fn new(config: QqOfficialConfig, deps: QqOfficialDeps) -> Result<Self, SolenError> {
        Self::new_with_monotonic_clock(
            config,
            deps,
            Arc::new(solen_core::ports::SystemMonotonicClock::new()),
        )
    }

    /// Injects elapsed time for token lifetimes, not signed callback timestamps.
    ///
    /// # Errors
    /// Returns the same configuration errors as [`Self::new`].
    pub fn new_with_monotonic_clock(
        config: QqOfficialConfig,
        deps: QqOfficialDeps,
        monotonic: Arc<dyn solen_core::ports::MonotonicClock>,
    ) -> Result<Self, SolenError> {
        let invalid = || denied("invalid_qq_config");
        let app = config
            .app_id
            .clone()
            .filter(|s| protocol::opaque(s))
            .ok_or_else(invalid)?;
        let reference = config
            .client_secret_ref
            .clone()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(invalid)?;
        if config.mode != "webhook"
            || !(30..=600).contains(&config.replay_window_secs)
            || !(60..=3600).contains(&config.group_passive_window_secs)
            || !(100..=2000).contains(&config.max_outbound_chars)
            || config.max_images_per_message > 8
        {
            return Err(invalid());
        }
        let (auth, api) = protocol::endpoints(&config)?;
        let tokens = SingleflightTokenCache::new(
            (ChannelKind::QqOfficial, app.clone(), auth.base().to_owned()),
            reference.clone(),
            deps.secrets.clone(),
            monotonic,
        );
        Ok(Self {
            config,
            deps,
            app,
            reference,
            auth,
            api,
            #[cfg(any(test, feature = "test-support"))]
            synthetic: None,
            network: ImageFetcher::new(),
            tokens,
            tracker: PassiveSeqTracker::default(),
            hydration: tokio::sync::Mutex::default(),
        })
    }
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-support"))]
    pub fn use_synthetic_api(&mut self, api: Arc<dyn SyntheticApi>) {
        self.deps.images = api.clone();
        self.synthetic = Some(api);
    }
    fn now(&self) -> i64 {
        read_now_unix(self.deps.clock.as_ref())
    }
    async fn ensure_revocations_loaded(&self) -> Result<(), SolenError> {
        if self.tracker.hydrated() {
            return Ok(());
        }
        let _guard = self.hydration.lock().await;
        if self.tracker.hydrated() {
            return Ok(());
        }
        let rows = self.deps.revocations.load_revocations().await?;
        self.tracker.merge_persisted(rows, self.now());
        Ok(())
    }
    async fn receive(&self, r: WebhookRequest<'_>) -> Result<WebhookResponse, Status> {
        if r.body.len() > self.config.max_webhook_body_bytes {
            return Err(Status::BadRequest);
        }
        let secret = self
            .deps
            .secrets
            .resolve(&self.reference)
            .await
            .ok()
            .flatten()
            .ok_or(Status::Unauthorized)?;
        let key = crypto::verify(
            r,
            &self.app,
            secret.expose(),
            self.now(),
            self.config.replay_window_secs,
        )
        .ok_or(Status::Unauthorized)?;
        let v: Value = serde_json::from_slice(r.body).map_err(|_error| Status::BadRequest)?;
        match v.get("op").and_then(Value::as_u64) {
            Some(13) => Ok(WebhookResponse {
                status: Status::Ok,
                body: crypto::challenge(&key, &v)
                    .ok_or(Status::BadRequest)?
                    .to_string(),
            }),
            Some(0) => self.dispatch(&v).await,
            _ => Ok(WebhookResponse {
                status: Status::BadRequest,
                body: r#"{"error":"unsupported_opcode"}"#.into(),
            }),
        }
    }
    async fn enrich_inner(&self, req: EnrichmentRequest) -> Result<EnrichmentOutcome, SolenError> {
        let spec = req.spec;
        if spec.channel != ChannelKind::QqOfficial
            || spec.quote_message_id.is_some()
            || spec.image_locators.len() > self.config.max_images_per_message
        {
            return Err(denied("invalid_enrichment"));
        }
        let slot = self
            .tracker
            .slot(&self.key(spec.conversation_key.as_str(), &spec.platform_msg_id))?;
        let mut lease = self.deps.budget.begin_turn(req.max_total_media_bytes);
        let mut out = EnrichmentOutcome::default();
        for url in spec.image_locators {
            slot.check(self.now(), None)?;
            let reason = if req.vision != VisionCapability::Supported {
                "model_no_vision"
            } else if let Some(budget) = lease.reserve(self.config.max_image_bytes) {
                match self.deps.images.fetch_image(&url, budget.limit()).await {
                    Ok(image) => {
                        let n = image.bytes().len();
                        budget
                            .commit(n)
                            .ok_or_else(|| denied("media_budget_exhausted"))?;
                        out.media_bytes_held = out.media_bytes_held.saturating_add(n);
                        out.image_blocks.push(ContentBlock::Image { image });
                        continue;
                    }
                    Err(err) => err.safe_degrade_reason(),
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
}
impl ReadinessProbe for QqOfficialChannel {
    fn component_name(&self) -> &'static str {
        "channel.qq_official"
    }
    fn is_ready(&self) -> bool {
        self.config.enabled
    }
}
impl WebhookIngressPort for QqOfficialChannel {
    fn channel_kind(&self) -> ChannelKind {
        ChannelKind::QqOfficial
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
            signature: "x-signature-ed25519",
            timestamp: "x-signature-timestamp",
            nonce: None,
            auxiliary: Some("x-bot-appid"),
        }
    }
    fn handle_webhook<'a>(
        &'a self,
        r: WebhookRequest<'a>,
    ) -> BoxFuture<'a, Result<WebhookResponse, SolenError>> {
        Box::pin(async move {
            Ok(self
                .receive(r)
                .await
                .unwrap_or_else(|status| WebhookResponse {
                    status,
                    body: if status == Status::Unauthorized {
                        r#"{"error":"unauthorized"}"#
                    } else {
                        r#"{"error":"request_failed"}"#
                    }
                    .into(),
                }))
        })
    }
}
impl InboundEnrichmentPort for QqOfficialChannel {
    fn channel_kind(&self) -> ChannelKind {
        ChannelKind::QqOfficial
    }
    fn enrich<'a>(
        &'a self,
        req: EnrichmentRequest,
        cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<EnrichmentOutcome, SolenError>> {
        Box::pin(async move {
            tokio::select! {biased;()=cancelled(cancel)=>Err(stopped()),v=tokio::time::timeout(Duration::from_millis(self.config.enrichment_timeout_ms),self.enrich_inner(req))=>v.map_err(|_error|failed())?}
        })
    }
}

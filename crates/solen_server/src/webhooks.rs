//! Webhook readiness, credential validation and supervised Feishu identity refresh.
use super::ServerError;
use crate::runtime::{EngineSink, require_credential};
use aster_forge_logging::warn;
use aster_forge_utils::time::TimeSource;
use solen_channels::{
    ChannelRouter, FeishuChannel, FeishuDeps, ImageFetcher, feishu::SyntheticApi,
    media::GlobalMediaBudget,
};
use solen_core::{
    config::FeishuConfig,
    ports::{AccessRuleRepo, ReadinessProbe},
};
use solen_storage::SolenStorage;
use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub(super) struct Binding<C> {
    pub channel: Arc<C>,
    sink: Arc<EngineSink>,
    shutdown: OnceLock<CancellationToken>,
    discover: bool,
}
impl<C: ReadinessProbe> ReadinessProbe for Binding<C> {
    fn component_name(&self) -> &'static str {
        self.channel.component_name()
    }
    fn is_ready(&self) -> bool {
        self.shutdown
            .get()
            .is_some_and(|token| !token.is_cancelled())
            && self.sink.engine().is_some()
            && self.channel.is_ready()
    }
}

impl<C> Binding<C> {
    pub fn new(channel: Arc<C>, sink: Arc<EngineSink>) -> Self {
        Self {
            channel,
            sink,
            shutdown: OnceLock::new(),
            discover: false,
        }
    }
    pub fn activate(&self, shutdown: &CancellationToken) {
        self.shutdown.get_or_init(|| shutdown.clone());
    }
}

pub(super) async fn assemble(
    config: &FeishuConfig,
    storage: &Arc<SolenStorage>,
    clock: Arc<dyn TimeSource>,
    sink: Arc<EngineSink>,
    router: &mut ChannelRouter,
    budget: GlobalMediaBudget,
    synthetic: Option<Arc<dyn SyntheticApi>>,
) -> Result<Option<Arc<Binding<FeishuChannel>>>, ServerError> {
    if !config.enabled {
        return Ok(None);
    }
    for name in [
        &config.app_secret_ref,
        &config.encrypt_key_ref,
        &config.verification_token_ref,
    ]
    .into_iter()
    .flatten()
    {
        require_credential(storage.as_ref(), name, "feishu").await?;
    }
    let count = storage
        .list_rules()
        .await?
        .iter()
        .filter(|r| r.scope_key == "*" && r.principal_id == "*")
        .count();
    if count != 0 {
        warn!(
            wildcard_rules = count,
            "global_wildcard_access_rule_present_review_recommended"
        );
    }
    let mut channel = FeishuChannel::new(
        config.clone(),
        FeishuDeps {
            secrets: storage.clone(),
            clock,
            ingress: sink.clone(),
            images: Arc::new(ImageFetcher::new()),
            budget,
        },
    )?;
    if let Some(api) = synthetic {
        channel.use_synthetic_api(api);
    }
    let channel = Arc::new(channel);
    // ControlPlaneState probes this binding directly; do not also probe it via the router.
    router.register_outbound("Feishu", channel.clone(), None);
    router.register_webhook(channel.clone());
    let mut binding = Binding::new(channel, sink);
    binding.discover = config.bot_open_id.is_none();
    Ok(Some(Arc::new(binding)))
}

impl Binding<FeishuChannel> {
    pub async fn start(&self, shutdown: &CancellationToken) -> Option<Refresh> {
        self.activate(shutdown);
        if !self.discover {
            return None;
        }
        Some(Refresh {
            channel: self.channel.clone(),
            shutdown: shutdown.clone(),
            delay: refresh(&self.channel, shutdown).await?,
        })
    }
}

async fn refresh(channel: &FeishuChannel, shutdown: &CancellationToken) -> Option<Duration> {
    tokio::select! {
        biased;
        () = shutdown.cancelled() => None,
        result = channel.refresh_bot(None) => Some(if result.is_ok() {
            Duration::from_mins(30)
        } else {
            warn!("feishu_bot_open_id_unavailable");
            Duration::from_mins(1)
        })
    }
}

pub(super) struct Refresh {
    channel: Arc<FeishuChannel>,
    shutdown: CancellationToken,
    delay: Duration,
}
impl Refresh {
    pub fn spawn(mut self) -> JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = self.shutdown.cancelled() => break,
                    () = tokio::time::sleep(self.delay) => {}
                }
                let Some(delay) = refresh(&self.channel, &self.shutdown).await else {
                    break;
                };
                self.delay = delay;
            }
        })
    }
}

//! Webhook readiness, credential validation and supervised Feishu identity refresh.
use super::{ServerError, shutdown_join};
use crate::runtime::{EngineSink, RuntimeClocks, require_credential};
use aster_forge_logging::warn;
use solen_channels::feishu::ws::FeishuWs;
use solen_channels::{
    ChannelRouter, FeishuChannel, FeishuDeps, ImageFetcher, media::GlobalMediaBudget,
};
use solen_core::{
    config::{FeishuConfig, FeishuConnectionMode},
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
    pub ws: Option<Arc<FeishuWs>>,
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
            && self.ws.as_ref().is_none_or(|ws| ws.is_ready())
    }
}

impl<C> Binding<C> {
    pub fn new(channel: Arc<C>, sink: Arc<EngineSink>) -> Self {
        Self {
            channel,
            sink,
            shutdown: OnceLock::new(),
            discover: false,
            ws: None,
        }
    }
    pub fn activate(&self, shutdown: &CancellationToken) {
        self.shutdown.get_or_init(|| shutdown.clone());
    }
}

pub(super) async fn assemble(
    config: &FeishuConfig,
    storage: &Arc<SolenStorage>,
    clocks: &RuntimeClocks,
    sink: Arc<EngineSink>,
    router: &mut ChannelRouter,
    budget: GlobalMediaBudget,
    #[cfg(any(test, feature = "test-support"))] synthetic: Option<
        Arc<dyn solen_channels::feishu::SyntheticApi>,
    >,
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
    let channel = FeishuChannel::new_with_monotonic_clock(
        config.clone(),
        FeishuDeps {
            secrets: storage.clone(),
            clock: clocks.wall.clone(),
            ingress: sink.clone(),
            images: Arc::new(ImageFetcher::new()),
            budget,
        },
        clocks.monotonic.clone(),
    )?;
    #[cfg(any(test, feature = "test-support"))]
    let mut channel = channel;
    #[cfg(any(test, feature = "test-support"))]
    if let Some(api) = synthetic {
        channel.use_synthetic_api(api);
    }
    let channel = Arc::new(channel);
    // ControlPlaneState probes this binding directly; do not also probe it via the router.
    router.register_outbound("Feishu", channel.clone(), None);
    if config.mode == FeishuConnectionMode::Webhook {
        router.register_webhook(channel.clone());
    }
    let mut binding = Binding::new(channel, sink);
    if config.mode == FeishuConnectionMode::LongConnection {
        binding.ws = Some(Arc::new(FeishuWs::for_channel(&binding.channel)?));
    }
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

/// Exclusive lifecycle boundary for the Feishu long-connection transport.
///
/// Constructed only when `FeishuConfig.mode == LongConnection`; the webhook path never
/// starts it, and long-connection mode never mounts the HTTP webhook route. The task runs
/// under its own child cancellation token and [`Self::stop`] cancels and joins it.
pub(super) struct LongConnection {
    shutdown: CancellationToken,
    handle: JoinHandle<()>,
}

impl LongConnection {
    /// Spawns the long-connection loop on a child of the runtime shutdown token.
    pub fn start(client: &Arc<FeishuWs>, shutdown: &CancellationToken) -> Self {
        let token = shutdown.child_token();
        let handle = client.spawn(token.clone());
        Self::new(token, handle)
    }
    fn new(shutdown: CancellationToken, handle: JoinHandle<()>) -> Self {
        Self { shutdown, handle }
    }

    /// Cancels the child token and joins the transport task deterministically.
    pub async fn stop(self) {
        self.shutdown.cancel();
        shutdown_join::observe_join(self.handle.await, "feishu_long_connection");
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

#[cfg(test)]
mod tests {
    use super::LongConnection;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use tokio_util::sync::CancellationToken;

    #[tokio::test]
    async fn long_connection_stop_cancels_and_joins_task() {
        let parent = CancellationToken::new();
        let token = parent.child_token();
        let task_token = token.clone();
        let finished = Arc::new(AtomicBool::new(false));
        let task_flag = Arc::clone(&finished);
        let handle = tokio::spawn(async move {
            task_token.cancelled().await;
            task_flag.store(true, Ordering::Release);
        });
        let connection = LongConnection::new(token, handle);
        connection.stop().await;
        assert!(finished.load(Ordering::Acquire));
    }
}

//! Subsystem assembly for `solend`: channels, tools, engine, HTTP control plane, and UDS IPC.

use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use aster_forge_metrics::MetricsProvider;
use aster_forge_runtime::{
    AsterRuntime, RuntimeComponentKind, RuntimeServiceComponent,
    try_runtime_component_with_shutdown,
};
use aster_forge_utils::time::TimeSource;
use solen_channels::{
    ChannelRouter, FeishuChannel, ImageFetcher, LocalChannel, OneBotChannelDeps, OneBotV11Channel,
    QqOfficialChannel, QqOfficialDeps, media::GlobalMediaBudget,
};
use solen_control::{ControlPlaneState, build_router};
use solen_core::channel::ChannelKind;
#[cfg(feature = "web-ui")]
use solen_core::config::ConfigError;
use solen_core::config::{FeishuConnectionMode, OneBotConnectionMode, PortPolicy, SolenConfig};
use solen_core::error::SolenError;
#[cfg(feature = "reminders")]
use solen_core::ports::ReminderStorePort;
use solen_core::ports::{
    AccessRuleRepo, BoxFuture, ChannelOutboundPort, ConversationRepo, DedupRepo,
    InboundAdmissionOutcome, InboundDispatchPort, InboundMessage, LlmProviderPort, MemoryRepo,
    MonotonicClock, ReadinessProbe, ReverseWsIngressPort, SecretStore, SystemMonotonicClock,
    ToolRegistryPort, WebhookAdmissionRequest,
};
#[cfg(feature = "reminders")]
use solen_engine::ReminderDispatcher;
use solen_engine::{
    DeterministicInterjectionDecider, EnginePorts, EngineRuntime, IngressGuard, IngressGuardConfig,
    ReplyPacingDefaults,
};
use solen_plugins::{BuiltinToolDeps, SsrfSafeHttpClient, ToolRegistry, build_tool_registry};
use solen_providers::ProviderRouter;
use solen_storage::{SolenStorage, StorageOpenOptions};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::PreparedServer;
use crate::ServerError;
use crate::control::{AuthSnapshot, ControlFacade};
use crate::provider_wiring;
use crate::reload::{ReloadGate, ReloadSource};
use crate::startup_audit;
use crate::webhooks;

/// Boxed HTTP service future type stored by [`AsterRuntime`].
pub(crate) type HttpServiceFuture = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;

// The engine owns the outbound channel map, so the return edge must not keep it alive.
pub(crate) struct EngineSink(std::sync::OnceLock<std::sync::Weak<EngineRuntime>>);

impl EngineSink {
    pub(crate) fn engine(&self) -> Option<Arc<EngineRuntime>> {
        self.0.get()?.upgrade()
    }
}

impl InboundDispatchPort for EngineSink {
    fn admit_webhook(
        &self,
        request: WebhookAdmissionRequest,
    ) -> BoxFuture<'_, Result<InboundAdmissionOutcome, SolenError>> {
        Box::pin(async move {
            let Some(engine) = self.engine() else {
                return Ok(InboundAdmissionOutcome::Closing);
            };
            engine.admit_webhook(request).await
        })
    }

    fn dispatch(&self, message: InboundMessage) -> BoxFuture<'_, Result<(), SolenError>> {
        Box::pin(async move {
            let engine = self.engine().ok_or(SolenError::Cancelled {
                component: "server",
            })?;
            engine.dispatch(message).await
        })
    }
}

pub(crate) struct Webhooks {
    feishu: Option<Arc<webhooks::Binding<FeishuChannel>>>,
    qq: Option<Arc<webhooks::Binding<QqOfficialChannel>>>,
}

pub(crate) struct Adapters {
    local_channel: LocalChannel,
    channel_router: ChannelRouter,
    onebot_channel: Option<Arc<OneBotV11Channel>>,
    hooks: Webhooks,
    sink: Arc<EngineSink>,
}

pub(super) struct RuntimeClocks {
    pub(super) wall: Arc<dyn TimeSource>,
    pub(super) monotonic: Arc<dyn MonotonicClock>,
}

impl RuntimeClocks {
    pub(super) fn new(wall: Arc<dyn TimeSource>) -> Self {
        Self {
            wall,
            monotonic: Arc::new(SystemMonotonicClock::new()),
        }
    }
}

#[derive(Default)]
pub(crate) struct Synthetic {
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) feishu: Option<Arc<dyn solen_channels::feishu::SyntheticApi>>,
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) qq: Option<Arc<dyn solen_channels::qq_official::SyntheticApi>>,
}

struct CoreParts {
    storage: SolenStorage,
    storage_arc: Arc<SolenStorage>,
    providers: Arc<ProviderRouter>,
    metrics: MetricsProvider,
    local_channel: LocalChannel,
    channel_router: ChannelRouter,
    onebot_channel: Option<Arc<OneBotV11Channel>>,
    hooks: Webhooks,
    tool_registry: Arc<ToolRegistry>,
    engine: Arc<EngineRuntime>,
    outbound_map: BTreeMap<ChannelKind, Arc<dyn ChannelOutboundPort>>,
}

async fn assemble_core(
    config: &SolenConfig,
    clocks: &RuntimeClocks,
    storage_options: StorageOpenOptions,
    synthetic: Synthetic,
) -> Result<CoreParts, ServerError> {
    let storage =
        SolenStorage::open_with_options(&config.storage, Arc::clone(&clocks.wall), storage_options)
            .await?;
    let storage_arc = Arc::new(storage.clone());
    let (router, metrics) =
        provider_wiring::build_router_and_metrics(config, &storage_arc, clocks)?;
    let providers = Arc::new(router);
    let Adapters {
        local_channel,
        channel_router,
        onebot_channel,
        hooks,
        sink,
    } = assemble_channels(config, &storage_arc, clocks, synthetic).await?;
    let tool_registry = prepare_tools(config, &storage_arc, Arc::clone(&clocks.wall)).await?;
    let outbound_map = channel_router.channel_map();
    let engine = Arc::new(build_engine_runtime(
        config,
        &storage_arc,
        &providers,
        &tool_registry,
        outbound_map.clone(),
        clocks,
    ));
    bind_channels(&engine, sink, onebot_channel.as_ref(), &hooks, config);
    Ok(CoreParts {
        storage,
        storage_arc,
        providers,
        metrics,
        local_channel,
        channel_router,
        onebot_channel,
        hooks,
        tool_registry,
        engine,
        outbound_map,
    })
}

pub(crate) async fn prepare(
    config: &SolenConfig,
    clocks: RuntimeClocks,
    storage_options: StorageOpenOptions,
    reload_source: Option<ReloadSource>,
    synthetic: Synthetic,
) -> Result<PreparedServer, ServerError> {
    config.validate_with_policy(PortPolicy::AllowEphemeral)?;
    #[cfg(feature = "web-ui")]
    validate_web_ui_mounts(config)?;
    let CoreParts {
        storage,
        storage_arc,
        providers,
        metrics,
        local_channel,
        channel_router,
        onebot_channel,
        hooks,
        tool_registry,
        engine,
        outbound_map,
    } = assemble_core(config, &clocks, storage_options, synthetic).await?;
    let time_source = clocks.wall;
    let reload = Arc::new(ReloadGate::new(enabled_mcp_servers(config)));
    let facade = build_control_facade(
        config,
        reload_source,
        &time_source,
        &storage_arc,
        &engine,
        &tool_registry,
        &providers,
        &channel_router,
        Arc::clone(&reload),
    );
    let (local_addr, runtime, shutdown_token, metrics, control_state) = match setup_http_plane(
        config,
        facade,
        &channel_router,
        onebot_channel.as_ref(),
        &hooks,
        time_source.clone(),
        metrics,
    )
    .await
    {
        Ok(parts) => parts,
        Err(err) => {
            abort_prepared(&tool_registry, &engine).await;
            return Err(err);
        }
    };

    #[cfg(unix)]
    let local_ipc = start_local_ipc_or_abort(
        config,
        &storage_arc,
        &engine,
        &tool_registry,
        &providers,
        &time_source,
        &reload,
        &shutdown_token,
    )
    .await?;

    if let Some(binding) = hooks.qq {
        binding.activate(&shutdown_token);
    }
    let feishu_ws = hooks.feishu.as_ref().and_then(|binding| binding.ws.clone());
    let bot_refresh = if let Some(binding) = hooks.feishu {
        binding.start(&shutdown_token).await
    } else {
        None
    };
    let onebot_forward_task = spawn_onebot_forward_if_enabled(config, onebot_channel.as_ref());
    let pruner = provider_wiring::start_pruner(config, &storage_arc, &time_source, &shutdown_token);

    #[cfg(feature = "reminders")]
    let reminders = spawn_optional_reminders(config, &storage_arc, outbound_map, time_source);
    #[cfg(not(feature = "reminders"))]
    let _ = outbound_map;

    Ok(PreparedServer {
        local_addr,
        runtime,
        shutdown_token,
        metrics,
        control_state,
        reload,
        storage,
        engine,
        tool_registry,
        #[cfg(feature = "reminders")]
        reminder_dispatcher: reminders.dispatcher,
        #[cfg(feature = "reminders")]
        reminder_task: reminders.task,
        bot_refresh,
        feishu_ws,
        onebot_channel,
        onebot_forward_task,
        budget_pruner: pruner,
        channel_router,
        local_channel,
        shutdown_grace: Duration::from_secs(config.engine.shutdown_grace_secs.max(1)),
        #[cfg(unix)]
        local_ipc,
    })
}

fn enabled_mcp_servers(config: &SolenConfig) -> usize {
    config
        .tools
        .mcp_servers
        .iter()
        .filter(|server| server.enabled)
        .count()
}

async fn abort_prepared(tools: &Arc<ToolRegistry>, engine: &Arc<EngineRuntime>) {
    tools.shutdown().await;
    engine.shutdown(Duration::from_secs(1)).await;
}

#[expect(
    clippy::too_many_arguments,
    reason = "composition-root facade assembly wires all prepared runtime handles"
)]
fn build_control_facade(
    config: &SolenConfig,
    reload_source: Option<ReloadSource>,
    time_source: &Arc<dyn TimeSource>,
    storage: &Arc<SolenStorage>,
    engine: &Arc<EngineRuntime>,
    tools: &Arc<ToolRegistry>,
    providers: &Arc<ProviderRouter>,
    channel_router: &ChannelRouter,
    reload: Arc<ReloadGate>,
) -> ControlFacade {
    ControlFacade {
        storage: Arc::clone(storage),
        engine: Arc::clone(engine),
        tools: Arc::clone(tools),
        providers: Arc::clone(providers),
        channels: channel_router.descriptors(),
        control_key: config
            .server
            .control_token_ref
            .clone()
            .filter(|name| !name.starts_with("${")),
        reminders_enabled: cfg!(feature = "reminders") && config.tools.reminders.enabled,
        reload_source: reload_source.map(Arc::new),
        reload,
        shutdown: CancellationToken::new(),
        budget: config.budget.clone(),
        time_source: Arc::clone(time_source),
    }
}

#[cfg(unix)]
#[expect(
    clippy::too_many_arguments,
    reason = "composition-root UDS startup needs every prepared runtime handle"
)]
async fn start_local_ipc_or_abort(
    config: &SolenConfig,
    storage: &Arc<SolenStorage>,
    engine: &Arc<EngineRuntime>,
    tools: &Arc<ToolRegistry>,
    providers: &Arc<ProviderRouter>,
    time_source: &Arc<dyn TimeSource>,
    reload: &Arc<ReloadGate>,
    shutdown_token: &CancellationToken,
) -> Result<Option<crate::uds::LocalIpcRuntime>, ServerError> {
    let state = Arc::new(crate::uds::LocalIpcState::new(
        Arc::clone(storage),
        Arc::clone(engine),
        tools,
        providers,
        Arc::new(config.clone()),
        time_source,
        reload,
    ));
    match crate::uds::start_local_ipc(state, shutdown_token).await {
        Ok(runtime_handle) => Ok(Some(runtime_handle)),
        Err(err) => {
            abort_prepared(tools, engine).await;
            Err(err)
        }
    }
}

#[cfg(feature = "web-ui")]
fn validate_web_ui_mounts(config: &SolenConfig) -> Result<(), ConfigError> {
    let feishu_webhook = config.channels.feishu.mode == FeishuConnectionMode::Webhook;
    let mut paths = vec![
        config.channels.qq_official.webhook_path.as_str(),
        config.channels.onebot_v11.reverse_ws_path.as_str(),
    ];
    if feishu_webhook {
        paths.push(config.channels.feishu.webhook_path.as_str());
    }
    for path in paths {
        if solen_control::web_ui_mount_conflict(path) {
            return Err(ConfigError::InvalidChannelSetting {
                detail: "channel mount path conflicts with embedded web UI".to_owned(),
            });
        }
    }
    Ok(())
}

pub(crate) async fn require_credential(
    store: &dyn SecretStore,
    name: &str,
    component: &'static str,
) -> Result<(), ServerError> {
    if name.is_empty()
        || store.resolve(name).await?.is_none_or(|s| {
            s.expose().trim().is_empty() || s.expose().chars().any(char::is_control)
        })
    {
        return Err(SolenError::PolicyDenied {
            component,
            reason: "credential_unavailable",
        }
        .into());
    }
    Ok(())
}

async fn assemble_channels(
    config: &SolenConfig,
    storage_arc: &Arc<SolenStorage>,
    clocks: &RuntimeClocks,
    synthetic: Synthetic,
) -> Result<Adapters, ServerError> {
    let local_channel = LocalChannel::new();
    #[cfg(not(any(test, feature = "test-support")))]
    let Synthetic {} = synthetic;
    let (mut channel_router, onebot_channel) =
        build_channel_router(config, &local_channel, storage_arc, clocks)?;
    let sink = Arc::new(EngineSink(std::sync::OnceLock::new()));
    let budget = GlobalMediaBudget::default();
    let feishu = webhooks::assemble(
        &config.channels.feishu,
        storage_arc,
        clocks,
        sink.clone(),
        &mut channel_router,
        budget.clone(),
        #[cfg(any(test, feature = "test-support"))]
        synthetic.feishu,
    )
    .await?;
    let q = &config.channels.qq_official;
    let qq = if q.enabled {
        require_credential(
            storage_arc.as_ref(),
            q.client_secret_ref.as_deref().unwrap_or_default(),
            "qq_official",
        )
        .await?;
        let channel = QqOfficialChannel::new_with_monotonic_clock(
            q.clone(),
            QqOfficialDeps {
                secrets: storage_arc.clone(),
                clock: clocks.wall.clone(),
                ingress: sink.clone(),
                images: Arc::new(ImageFetcher::new()),
                budget,
                revocations: storage_arc.clone(),
            },
            clocks.monotonic.clone(),
        )?;
        #[cfg(any(test, feature = "test-support"))]
        let mut channel = channel;
        #[cfg(any(test, feature = "test-support"))]
        if let Some(api) = synthetic.qq {
            channel.use_synthetic_api(api);
        }
        let channel = Arc::new(channel);
        channel_router.register_outbound("QQ Official", channel.clone(), None);
        channel_router.register_webhook(channel.clone());
        Some(Arc::new(webhooks::Binding::new(channel, sink.clone())))
    } else {
        None
    };
    let hooks = Webhooks { feishu, qq };

    Ok(Adapters {
        local_channel,
        channel_router,
        onebot_channel,
        hooks,
        sink,
    })
}

fn bind_channels(
    engine: &Arc<EngineRuntime>,
    sink: Arc<EngineSink>,
    onebot_channel: Option<&Arc<OneBotV11Channel>>,
    hooks: &Webhooks,
    config: &SolenConfig,
) {
    sink.0.get_or_init(|| Arc::downgrade(engine));
    if let Some(onebot) = onebot_channel {
        onebot.set_inbound_sink(sink);
    }
    if let Some(adapter) = &hooks.qq {
        engine.register_enricher(
            adapter.channel.clone(),
            Duration::from_millis(config.channels.qq_official.enrichment_timeout_ms),
        );
    }
    if let Some(adapter) = &hooks.feishu {
        engine.register_enricher(
            adapter.channel.clone(),
            Duration::from_millis(config.channels.feishu.enrichment_timeout_ms),
        );
    }
}

async fn prepare_tools(
    config: &SolenConfig,
    storage: &Arc<SolenStorage>,
    time_source: Arc<dyn TimeSource>,
) -> Result<Arc<ToolRegistry>, ServerError> {
    let deps = BuiltinToolDeps {
        http: SsrfSafeHttpClient::new(),
        secret_store: Some(storage.clone()),
        memory_repo: Some(storage.clone()),
        #[cfg(feature = "reminders")]
        reminder_store: Some(storage.clone()),
        time_source,
    };
    Ok(Arc::new(build_tool_registry(&config.tools, deps).await?))
}

fn build_readiness_probes(
    storage: &Arc<SolenStorage>,
    providers: &Arc<ProviderRouter>,
    router_probe: Arc<ChannelRouter>,
    tool_registry: &Arc<ToolRegistry>,
    engine: &EngineRuntime,
    onebot_channel: Option<&Arc<OneBotV11Channel>>,
) -> Vec<Arc<dyn ReadinessProbe>> {
    let mut probes: Vec<Arc<dyn ReadinessProbe>> = vec![
        Arc::clone(storage) as Arc<dyn ReadinessProbe>,
        Arc::clone(providers) as Arc<dyn ReadinessProbe>,
        router_probe as Arc<dyn ReadinessProbe>,
        Arc::clone(tool_registry) as Arc<dyn ReadinessProbe>,
        Arc::new(engine.clone()) as Arc<dyn ReadinessProbe>,
    ];
    if let Some(onebot) = onebot_channel {
        probes.push(Arc::clone(onebot) as Arc<dyn ReadinessProbe>);
    }
    probes
}

fn spawn_onebot_forward_if_enabled(
    config: &SolenConfig,
    onebot_channel: Option<&Arc<OneBotV11Channel>>,
) -> Option<(CancellationToken, JoinHandle<()>)> {
    if config.channels.onebot_v11.mode != OneBotConnectionMode::ForwardWs {
        return None;
    }
    let onebot = onebot_channel?;
    let ob_cancel = CancellationToken::new();
    let ob_handle = Arc::clone(onebot).spawn_forward_ws(ob_cancel.clone());
    Some((ob_cancel, ob_handle))
}

fn build_channel_router(
    config: &SolenConfig,
    local_channel: &LocalChannel,
    storage: &Arc<SolenStorage>,
    clocks: &RuntimeClocks,
) -> Result<(ChannelRouter, Option<Arc<OneBotV11Channel>>), ServerError> {
    let mut router = ChannelRouter::new();
    router.register_outbound(
        "Synthetic Local Channel",
        Arc::new(local_channel.clone()) as Arc<dyn ChannelOutboundPort>,
        None,
    );
    let onebot = if config.channels.onebot_v11.enabled {
        let adapter = Arc::new(OneBotV11Channel::new_with_monotonic_clock(
            config.channels.onebot_v11.clone(),
            OneBotChannelDeps {
                secret_store: Some(Arc::clone(storage) as Arc<dyn SecretStore>),
                time_source: clocks.wall.clone(),
                inbound_sink: None,
                image_fetcher: None,
            },
            clocks.monotonic.clone(),
        )?);
        router.register_outbound(
            "OneBot v11 Channel",
            Arc::clone(&adapter) as Arc<dyn ChannelOutboundPort>,
            None,
        );
        Some(adapter)
    } else {
        None
    };
    Ok((router, onebot))
}

async fn setup_http_plane(
    config: &SolenConfig,
    facade: ControlFacade,
    channels: &ChannelRouter,
    onebot_channel: Option<&Arc<OneBotV11Channel>>,
    hooks: &Webhooks,
    time_source: Arc<dyn TimeSource>,
    metrics: MetricsProvider,
) -> Result<
    (
        SocketAddr,
        AsterRuntime<HttpServiceFuture>,
        CancellationToken,
        MetricsProvider,
        ControlPlaneState,
    ),
    ServerError,
> {
    let mut probes = build_readiness_probes(
        &facade.storage,
        &facade.providers,
        Arc::new(channels.clone()),
        &facade.tools,
        &facade.engine,
        onebot_channel,
    );
    if let Some(binding) = &hooks.qq {
        probes.push(binding.clone());
    }
    if let Some(binding) = &hooks.feishu {
        probes.push(binding.clone());
    }
    let auth = AuthSnapshot::resolve(&config.server, facade.storage.as_ref()).await;
    startup_audit::emit_startup_warnings(config, &auth);
    let mode = if config.server.metrics_require_auth {
        solen_core::ports::MetricsAuthMode::RequireBearer
    } else {
        solen_core::ports::MetricsAuthMode::Public
    };
    let mut state = ControlPlaneState::with_probes(env!("CARGO_PKG_VERSION"), time_source, probes)
        .with_control_auth(Arc::new(auth), mode, config.server.max_api_body_bytes);
    if let Some(port) = onebot_channel
        .filter(|_| config.channels.onebot_v11.mode == OneBotConnectionMode::ReverseWs)
    {
        state = state.with_reverse_ws(port.clone() as Arc<dyn ReverseWsIngressPort>);
    }
    if let Some(binding) = &hooks.qq {
        state = state.with_webhook(binding.channel.clone())?;
    }
    if let Some(binding) = &hooks.feishu
        && config.channels.feishu.mode == FeishuConnectionMode::Webhook
    {
        state = state.with_webhook(binding.channel.clone())?;
    }
    let listener = bind_tcp_listener(config.server.socket_addr()?)?;
    let local_addr = listener.local_addr()?;
    let (runtime, shutdown_token, control_state) =
        build_http_runtime(listener, state, facade, metrics.clone())?;
    Ok((local_addr, runtime, shutdown_token, metrics, control_state))
}

fn build_engine_runtime(
    config: &SolenConfig,
    storage: &Arc<SolenStorage>,
    providers: &Arc<ProviderRouter>,
    tool_registry: &Arc<ToolRegistry>,
    channels: BTreeMap<ChannelKind, Arc<dyn ChannelOutboundPort>>,
    clocks: &RuntimeClocks,
) -> EngineRuntime {
    let guard = Arc::new(IngressGuard::with_clock(
        IngressGuardConfig {
            max_inflight_turns: config.engine.max_inflight_turns,
            rate_limit_burst: config.engine.rate_limit_burst,
            rate_limit_refill_per_sec: config.engine.rate_limit_refill_per_sec,
            ..IngressGuardConfig::default()
        },
        Arc::clone(storage) as Arc<dyn AccessRuleRepo>,
        Arc::clone(storage) as Arc<dyn DedupRepo>,
        clocks.monotonic.clone(),
    ));
    let engine_ports = Arc::new(EnginePorts {
        conversations: Arc::clone(storage) as Arc<dyn ConversationRepo>,
        memory: Arc::clone(storage) as Arc<dyn MemoryRepo>,
        llm: Arc::clone(providers) as Arc<dyn LlmProviderPort>,
        channels,
        tools: Some(Arc::clone(tool_registry) as Arc<dyn ToolRegistryPort>),
        time_source: clocks.wall.clone(),
    });
    let pacing = ReplyPacingDefaults::from_engine_settings(&config.engine);
    let engine = EngineRuntime::with_ports_decider_and_clock(
        config.engine.clone(),
        pacing,
        guard,
        engine_ports,
        Arc::new(DeterministicInterjectionDecider),
        clocks.monotonic.clone(),
    )
    .with_per_turn_max_tokens(config.budget.per_turn_max_tokens);
    let reaper_interval_secs = u64::try_from(
        config
            .engine
            .actor_idle_evict_secs
            .saturating_div(2)
            .clamp(1, 60),
    )
    .unwrap_or(60);
    engine.start_idle_reaper(Duration::from_secs(reaper_interval_secs));
    engine.start_dedup_pruner(
        Duration::from_secs(config.engine.inbound_dedup_prune_interval_secs.max(1)),
        config.engine.inbound_dedup_ttl_secs,
    );
    engine
}

#[cfg(feature = "reminders")]
struct SpawnedReminders {
    dispatcher: Option<Arc<ReminderDispatcher>>,
    task: Option<(CancellationToken, JoinHandle<()>)>,
}

#[cfg(feature = "reminders")]
fn spawn_optional_reminders(
    config: &SolenConfig,
    storage: &Arc<SolenStorage>,
    outbound_map: BTreeMap<ChannelKind, Arc<dyn ChannelOutboundPort>>,
    time_source: Arc<dyn TimeSource>,
) -> SpawnedReminders {
    if !config.tools.reminders.enabled {
        return SpawnedReminders {
            dispatcher: None,
            task: None,
        };
    }
    let dispatcher = Arc::new(ReminderDispatcher::new(
        Arc::clone(storage) as Arc<dyn ReminderStorePort>,
        outbound_map,
        Some(Arc::clone(storage) as Arc<dyn ConversationRepo>),
        time_source,
        Duration::from_secs(config.tools.reminders.poll_interval_secs.max(1)),
    ));
    let rem_cancel = CancellationToken::new();
    let rem_handle = Arc::clone(&dispatcher).spawn(rem_cancel.clone());
    SpawnedReminders {
        dispatcher: Some(dispatcher),
        task: Some((rem_cancel, rem_handle)),
    }
}

fn bind_tcp_listener(address: SocketAddr) -> io::Result<TcpListener> {
    let std_listener = std::net::TcpListener::bind(address)?;
    std_listener.set_nonblocking(true)?;
    TcpListener::from_std(std_listener)
}

fn build_http_runtime(
    listener: TcpListener,
    state: ControlPlaneState,
    mut facade: ControlFacade,
    metrics: MetricsProvider,
) -> Result<
    (
        AsterRuntime<HttpServiceFuture>,
        CancellationToken,
        ControlPlaneState,
    ),
    ServerError,
> {
    let builder = AsterRuntime::builder();
    let shutdown_token = builder.shutdown_token().clone();
    facade.shutdown = shutdown_token.clone();
    let control_state = state
        .with_shutdown_token(shutdown_token.clone())
        .with_control_admin(Arc::new(facade));
    let router = build_router(control_state.clone(), metrics);
    let ready_flag = control_state.clone();
    let builder = builder.component(try_runtime_component_with_shutdown(
        move |shutdown: CancellationToken| -> io::Result<RuntimeServiceComponent<HttpServiceFuture>> {
            let stop = shutdown.clone();
            let service: HttpServiceFuture = Box::pin(async move {
                axum::serve(
                    listener,
                    router.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(async move {
                    stop.cancelled().await;
                    ready_flag.stop_channel_ingress();
                })
                .await
            });
            Ok(RuntimeServiceComponent::new(
                "http",
                RuntimeComponentKind::Core,
                service,
                shutdown,
                || async {},
            ))
        },
    ))?;
    let runtime = builder.build()?;
    Ok((runtime, shutdown_token, control_state))
}

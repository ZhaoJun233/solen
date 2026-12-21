//! Layer 3 composition root for the `solend` daemon.
//!
//! Assembles all Layer 0–2 crates (`solen_core`, `solen_storage`, `solen_providers`,
//! `solen_channels`, `solen_plugins`, `solen_engine`, `solen_control`), installs panic and
//! logging hooks via `AsterForge`, wires live `ReadinessProbe` aggregation, and drives the
//! headless Axum HTTP listener inside `AsterRuntime` with deterministic shutdown and
//! `PRAGMA wal_checkpoint(PASSIVE)`.

#![cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::unimplemented,
        clippy::todo
    )
)]

mod control;
mod reload;
mod webhooks;
use control::{AuthSnapshot, ControlFacade};
use reload::ReloadGate;
use solen_core::ports::MetricsAuthMode;
use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use aster_forge_logging::{
    LevelFilter, LogFormat as ForgeLogFormat, Logging, LoggingConfig, OutputConfig, Retention,
    Rotation, StartupNotes, info,
};
use aster_forge_metrics::MetricsProvider;
use aster_forge_panic::{PanicHookConfig, install_panic_hook};
use aster_forge_runtime::{
    AsterRuntime, AsterRuntimeError, RuntimeComponentKind, RuntimeServiceComponent,
    try_runtime_component_with_shutdown,
};
use aster_forge_utils::time::{SystemClock, TimeSource};
use solen_channels::{
    ChannelRouter, FeishuChannel, ImageFetcher, LocalChannel, OneBotChannelDeps, OneBotV11Channel,
    QqOfficialChannel, QqOfficialDeps, media::GlobalMediaBudget,
};
use solen_control::{ControlPlaneState, ReadinessState, build_router};
use solen_core::channel::ChannelKind;
use solen_core::config::{
    ConfigError, LogFormat, LogLevel, LogOutputConfig, LogRotation, LoggingSettings,
    OneBotConnectionMode, PortPolicy, SolenConfig,
};
use solen_core::error::SolenError;
#[cfg(feature = "reminders")]
use solen_core::ports::ReminderStorePort;
use solen_core::ports::{
    AccessRuleRepo, ChannelOutboundPort, ConversationRepo, DedupRepo, InboundDispatchPort,
    LlmProviderPort, MemoryRepo, ReadinessProbe, ReverseWsIngressPort, SecretStore,
    ToolRegistryPort,
};
#[cfg(feature = "reminders")]
use solen_engine::ReminderDispatcher;
use solen_engine::{
    EnginePorts, EngineRuntime, IngressGuard, IngressGuardConfig, ReplyPacingDefaults,
};
use solen_plugins::{
    BuiltinToolDeps, PluginHostBuildError, SsrfSafeHttpClient, ToolRegistry, build_tool_registry,
};
use solen_providers::{ProviderBuildError, ProviderRouter};
use solen_storage::{
    ConfigLoadError, SolenStorage, StorageError, StorageOpenOptions, env_overrides_from_process,
    load_config_file,
};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

type HttpServiceFuture = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;

/// Errors returned while preparing or running `solend`.
#[derive(Debug, Error)]
pub enum ServerError {
    /// Configuration file reading, parsing, or validation failed.
    #[error(transparent)]
    ConfigLoad(#[from] ConfigLoadError),
    /// Pure domain configuration validation failed.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// Storage lock, migration, schema-version, or shutdown checkpoint failed.
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// Multi-provider LLM HTTP client construction failed.
    #[error(transparent)]
    Providers(#[from] ProviderBuildError),
    /// Unified tool registry or MCP client initialization failed.
    #[error(transparent)]
    Plugins(#[from] PluginHostBuildError),
    /// Channel adapter initialization failed.
    #[error(transparent)]
    Channel(#[from] SolenError),
    /// Logging initialization failed.
    #[error("logging initialization failed: {0}")]
    Logging(String),
    /// Metrics provider initialization or shutdown failed.
    #[error("metrics provider error: {0}")]
    Metrics(String),
    /// Listener binding or runtime IO failure.
    #[error("runtime IO error: {0}")]
    Io(#[from] io::Error),
    /// `AsterRuntime` lifecycle execution failed.
    #[error("runtime lifecycle error: {0}")]
    Runtime(#[from] AsterRuntimeError),
}

// The engine owns the outbound channel map, so the return edge must not keep it alive.
struct EngineSink(std::sync::OnceLock<std::sync::Weak<EngineRuntime>>);

impl EngineSink {
    fn engine(&self) -> Option<Arc<EngineRuntime>> {
        self.0.get()?.upgrade()
    }
}

impl InboundDispatchPort for EngineSink {
    fn admit_webhook(
        &self,
        request: solen_core::ports::WebhookAdmissionRequest,
    ) -> solen_core::ports::BoxFuture<
        '_,
        Result<solen_core::ports::InboundAdmissionOutcome, solen_core::error::SolenError>,
    > {
        Box::pin(async move {
            let Some(engine) = self.engine() else {
                return Ok(solen_core::ports::InboundAdmissionOutcome::Closing);
            };
            engine.admit_webhook(request).await
        })
    }

    fn dispatch(
        &self,
        message: solen_core::ports::InboundMessage,
    ) -> solen_core::ports::BoxFuture<'_, Result<(), solen_core::error::SolenError>> {
        Box::pin(async move {
            let engine = self
                .engine()
                .ok_or(solen_core::error::SolenError::Cancelled {
                    component: "server",
                })?;
            engine.dispatch(message).await
        })
    }
}

/// Prepared `solend` runtime bound to a TCP socket with live storage, providers, tools, and engine.
pub struct PreparedServer {
    local_addr: SocketAddr,
    runtime: AsterRuntime<HttpServiceFuture>,
    shutdown_token: CancellationToken,
    metrics: MetricsProvider,
    control_state: ControlPlaneState,
    reload: Arc<ReloadGate>,
    storage: SolenStorage,
    engine: Arc<EngineRuntime>,
    tool_registry: Arc<ToolRegistry>,
    #[cfg(feature = "reminders")]
    reminder_dispatcher: Option<Arc<ReminderDispatcher>>,
    #[cfg(feature = "reminders")]
    reminder_task: Option<(CancellationToken, JoinHandle<()>)>,
    bot_refresh: Option<webhooks::Refresh>,
    onebot_channel: Option<Arc<OneBotV11Channel>>,
    onebot_forward_task: Option<(CancellationToken, JoinHandle<()>)>,
    channel_router: ChannelRouter,
    local_channel: LocalChannel,
    shutdown_grace: Duration,
}

impl PreparedServer {
    /// Returns the actual bound socket address (useful when binding port `0` in tests).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
    /// Returns the runtime cancellation token for deterministic graceful shutdown.
    #[must_use]
    pub fn shutdown_token(&self) -> CancellationToken {
        self.shutdown_token.clone()
    }
    /// Returns a reference to the live Layer 2 [`EngineRuntime`].
    #[must_use]
    pub fn engine(&self) -> &EngineRuntime {
        &self.engine
    }

    /// Returns a reference to the live Layer 1 [`SolenStorage`].
    #[must_use]
    pub const fn storage(&self) -> &SolenStorage {
        &self.storage
    }

    /// Returns a reference to the in-process [`LocalChannel`] adapter.
    #[must_use]
    pub const fn local_channel(&self) -> &LocalChannel {
        &self.local_channel
    }

    /// Returns a reference to the unified [`ChannelRouter`].
    #[must_use]
    pub const fn channel_router(&self) -> &ChannelRouter {
        &self.channel_router
    }

    /// Returns the active [`OneBotV11Channel`] when `channels.onebot_v11.enabled` is `true`.
    #[must_use]
    pub fn onebot_channel(&self) -> Option<&Arc<OneBotV11Channel>> {
        self.onebot_channel.as_ref()
    }

    /// Returns a reference to the live unified [`ToolRegistry`] (supports atomic MCP hot-reload).
    #[must_use]
    pub const fn tool_registry(&self) -> &Arc<ToolRegistry> {
        &self.tool_registry
    }

    /// Returns the live [`ReminderDispatcher`] when reminders are enabled.
    #[cfg(feature = "reminders")]
    #[must_use]
    pub fn reminder_dispatcher(&self) -> Option<&Arc<ReminderDispatcher>> {
        self.reminder_dispatcher.as_ref()
    }

    /// Runs `AsterRuntime` until termination signal or cancellation, then stops the reminder
    /// dispatcher, drains engine actors, shuts down MCP sessions/subprocesses, checkpoints `SQLite`
    /// WAL (`PRAGMA wal_checkpoint(PASSIVE)`), and shuts down metrics.
    ///
    /// # Errors
    /// Returns [`ServerError`] if the HTTP server, runtime lifecycle, checkpoint, or metrics shutdown fails.
    pub async fn run(self) -> Result<(), ServerError> {
        let control_state = self.control_state;
        let refresh = self.bot_refresh.map(webhooks::Refresh::spawn);
        let run_result = self.runtime.run().await;
        let shutdown_started = tokio::time::Instant::now();
        self.shutdown_token.cancel();
        control_state.mark_ready(ReadinessState::NotReady);
        // Release webhook adapters stuck in first-permission reads before waiting for their
        // leases; already committed turns remain supervised until engine shutdown below.
        self.engine.cancel_admission();
        control_state.drain_channel_ingress().await;
        self.reload.drain().await;

        // Shutdown order:
        // 1) HTTP/Reverse WS (runtime.run) -> 2) OneBot Forward WS -> 3) ReminderDispatcher
        // -> 4) Engine actors/reaper/dedup-pruner/summary pool -> 5) MCP/ToolRegistry
        // -> 6) SQLite WAL checkpoint -> 7) Metrics.
        if let Some(handle) = refresh {
            drop(handle.await);
        }
        if let Some((ob_cancel, ob_handle)) = self.onebot_forward_task {
            ob_cancel.cancel();
            drop(ob_handle.await);
        }

        #[cfg(feature = "reminders")]
        if let Some((rem_cancel, rem_handle)) = self.reminder_task {
            rem_cancel.cancel();
            drop(rem_handle.await);
        }

        self.engine.shutdown(self.shutdown_grace).await;
        self.tool_registry.shutdown().await;
        // Engage the irreversible storage gate before awaiting shutdown so surviving clones
        // reject new reads and writes even if an external lease outlives the grace window. The
        // remaining grace only bounds how long the daemon waits for pool closure.
        self.storage.close_gate();
        let remaining_grace = self
            .shutdown_grace
            .saturating_sub(shutdown_started.elapsed());
        let storage_result = match tokio::time::timeout(
            remaining_grace,
            self.storage.checkpoint_and_close(),
        )
        .await
        {
            Ok(result) => result,
            Err(_elapsed) => {
                aster_forge_logging::warn!(
                    "storage close incomplete within shutdown grace; close gate engaged, outstanding leases still hold pool closure"
                );
                Ok(())
            }
        };
        let metrics_result = self
            .metrics
            .shutdown(Duration::from_secs(5))
            .await
            .map_err(|err| ServerError::Metrics(err.to_string()));
        let http_result = run_result?;
        http_result?;
        storage_result?;
        metrics_result
    }
}

/// Converts pure Layer 0 [`LoggingSettings`] into concrete `aster_forge_logging::LoggingConfig`.
#[must_use]
pub fn to_forge_logging_config(settings: &LoggingSettings) -> LoggingConfig {
    let level = map_log_level(settings.level);
    let targets = settings
        .targets
        .iter()
        .map(|(target, lvl)| (target.clone(), map_log_level(*lvl)))
        .collect();
    let outputs = settings.outputs.iter().map(map_log_output).collect();
    LoggingConfig {
        level,
        targets,
        outputs,
    }
}

const fn map_log_level(level: LogLevel) -> LevelFilter {
    match level {
        LogLevel::Off => LevelFilter::Off,
        LogLevel::Error => LevelFilter::Error,
        LogLevel::Warn => LevelFilter::Warn,
        LogLevel::Info => LevelFilter::Info,
        LogLevel::Debug => LevelFilter::Debug,
        LogLevel::Trace => LevelFilter::Trace,
    }
}

const fn map_log_format(format: LogFormat) -> ForgeLogFormat {
    match format {
        LogFormat::Text => ForgeLogFormat::Text,
        LogFormat::Json => ForgeLogFormat::Json,
    }
}

const fn map_log_rotation(rotation: LogRotation) -> Rotation {
    match rotation {
        LogRotation::Never => Rotation::Never,
        LogRotation::Hourly => Rotation::Hourly,
        LogRotation::Daily => Rotation::Daily,
    }
}

fn map_log_output(output: &LogOutputConfig) -> OutputConfig {
    match output {
        LogOutputConfig::Console { format } => OutputConfig::Console {
            format: map_log_format(*format),
        },
        LogOutputConfig::File {
            path,
            format,
            rotation,
            retention,
        } => OutputConfig::File {
            path: path.clone(),
            format: map_log_format(*format),
            rotation: map_log_rotation(*rotation),
            retention: retention.map(Retention::Files),
        },
    }
}

/// Prepares all subsystems with default storage options, binds the HTTP listener, and constructs `AsterRuntime`.
///
/// # Errors
/// Returns [`ServerError`] on lock contention, migration/DB failure, invalid address, socket bind, or metrics failure.
pub async fn prepare_server(
    config: &SolenConfig,
    time_source: Arc<dyn TimeSource>,
) -> Result<PreparedServer, ServerError> {
    prepare_server_with_storage_options(config, time_source, StorageOpenOptions::default()).await
}

/// Prepares all subsystems with explicit [`StorageOpenOptions`], binds the HTTP listener, and constructs `AsterRuntime`.
///
/// # Errors
/// Returns [`ServerError`] on lock contention, migration/DB failure, provider setup, socket bind, or metrics failure.
pub async fn prepare_server_with_storage_options(
    config: &SolenConfig,
    time_source: Arc<dyn TimeSource>,
    storage_options: StorageOpenOptions,
) -> Result<PreparedServer, ServerError> {
    prepare_server_with_config_path(config, time_source, storage_options, None).await
}

/// Bind the daemon to its startup file for subsequent MCP-only reloads.
///
/// # Errors
/// Returns a configuration, storage, adapter, or startup failure.
pub async fn prepare_server_with_config_path(
    config: &SolenConfig,
    time_source: Arc<dyn TimeSource>,
    storage_options: StorageOpenOptions,
    config_path: Option<&Path>,
) -> Result<PreparedServer, ServerError> {
    prepare(
        config,
        time_source,
        storage_options,
        config_path,
        Synthetic::default(),
    )
    .await
}

/// Exercise the daemon with an in-process Feishu service and the normal security policy.
#[doc(hidden)]
pub async fn prepare_server_with_synthetic_feishu(
    config: &SolenConfig,
    time_source: Arc<dyn TimeSource>,
    storage_options: StorageOpenOptions,
    api: Arc<dyn solen_channels::feishu::SyntheticApi>,
) -> Result<PreparedServer, ServerError> {
    prepare(
        config,
        time_source,
        storage_options,
        None,
        Synthetic {
            feishu: Some(api),
            ..Synthetic::default()
        },
    )
    .await
}

#[derive(Default)]
struct Synthetic {
    feishu: Option<Arc<dyn solen_channels::feishu::SyntheticApi>>,
    qq: Option<Arc<dyn solen_channels::qq_official::SyntheticApi>>,
}

/// Exercise the real webhook and actor pipeline with an in-process QQ service.
#[doc(hidden)]
pub async fn prepare_server_with_synthetic_qq(
    config: &SolenConfig,
    time_source: Arc<dyn TimeSource>,
    storage_options: StorageOpenOptions,
    api: Arc<dyn solen_channels::qq_official::SyntheticApi>,
) -> Result<PreparedServer, ServerError> {
    prepare(
        config,
        time_source,
        storage_options,
        None,
        Synthetic {
            qq: Some(api),
            ..Synthetic::default()
        },
    )
    .await
}

async fn prepare(
    config: &SolenConfig,
    time_source: Arc<dyn TimeSource>,
    storage_options: StorageOpenOptions,
    config_path: Option<&Path>,
    synthetic: Synthetic,
) -> Result<PreparedServer, ServerError> {
    config.validate_with_policy(PortPolicy::AllowEphemeral)?;
    #[cfg(feature = "web-ui")]
    validate_web_ui_mounts(config)?;
    let storage =
        SolenStorage::open_with_options(&config.storage, Arc::clone(&time_source), storage_options)
            .await?;
    let storage_arc = Arc::new(storage.clone());

    let providers = Arc::new(ProviderRouter::from_config(
        &config.providers,
        &config.models,
        Some(Arc::clone(&storage_arc) as Arc<dyn SecretStore>),
        Arc::clone(&time_source),
    )?);
    let Adapters {
        local_channel,
        channel_router,
        onebot_channel,
        hooks,
        sink,
    } = assemble_channels(config, &storage_arc, &time_source, synthetic).await?;
    let tool_registry = prepare_tools(config, &storage_arc, time_source.clone()).await?;

    let outbound_map = channel_router.channel_map();
    let engine = Arc::new(build_engine_runtime(
        config,
        &storage_arc,
        &providers,
        &tool_registry,
        outbound_map.clone(),
        Arc::clone(&time_source),
    ));
    bind_channels(&engine, sink, onebot_channel.as_ref(), &hooks, config);
    let reload = Arc::new(ReloadGate::default());
    let facade = ControlFacade {
        storage: storage_arc.clone(),
        engine: engine.clone(),
        tools: tool_registry.clone(),
        providers,
        channels: channel_router.descriptors(),
        control_key: config
            .server
            .control_token_ref
            .clone()
            .filter(|name| !name.starts_with("${")),
        reminders_enabled: cfg!(feature = "reminders") && config.tools.reminders.enabled,
        config_path: config_path.map(Path::to_owned),
        reload: reload.clone(),
        shutdown: CancellationToken::new(),
    };
    let (local_addr, runtime, shutdown_token, metrics, control_state) = match setup_http_plane(
        config,
        facade,
        &channel_router,
        onebot_channel.as_ref(),
        &hooks,
        time_source.clone(),
    )
    .await
    {
        Ok(parts) => parts,
        Err(err) => {
            // Guarantee stdio MCP child process trees and engine background tasks are torn
            // down cleanly if HTTP metrics or TCP bind fails during startup.
            tool_registry.shutdown().await;
            engine.shutdown(Duration::from_secs(1)).await;
            return Err(err);
        }
    };

    if let Some(binding) = hooks.qq {
        binding.activate(&shutdown_token);
    }
    let bot_refresh = if let Some(binding) = hooks.feishu {
        binding.start(&shutdown_token).await
    } else {
        None
    };
    let onebot_forward_task = spawn_onebot_forward_if_enabled(config, onebot_channel.as_ref());

    #[cfg(feature = "reminders")]
    let reminders = spawn_optional_reminders(config, &storage_arc, outbound_map, time_source);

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
        onebot_channel,
        onebot_forward_task,
        channel_router,
        local_channel,
        shutdown_grace: Duration::from_secs(config.engine.shutdown_grace_secs.max(1)),
    })
}

#[cfg(feature = "web-ui")]
fn validate_web_ui_mounts(config: &SolenConfig) -> Result<(), ConfigError> {
    for path in [
        config.channels.feishu.webhook_path.as_str(),
        config.channels.qq_official.webhook_path.as_str(),
        config.channels.onebot_v11.reverse_ws_path.as_str(),
    ] {
        if solen_control::web_ui_mount_conflict(path) {
            return Err(ConfigError::InvalidChannelSetting {
                detail: "channel mount path conflicts with embedded web UI".to_owned(),
            });
        }
    }
    Ok(())
}

async fn require_credential(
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
struct Webhooks {
    feishu: Option<Arc<webhooks::Binding<FeishuChannel>>>,
    qq: Option<Arc<webhooks::Binding<QqOfficialChannel>>>,
}
struct Adapters {
    local_channel: LocalChannel,
    channel_router: ChannelRouter,
    onebot_channel: Option<Arc<OneBotV11Channel>>,
    hooks: Webhooks,
    sink: Arc<EngineSink>,
}
async fn assemble_channels(
    config: &SolenConfig,
    storage_arc: &Arc<SolenStorage>,
    time_source: &Arc<dyn TimeSource>,
    synthetic: Synthetic,
) -> Result<Adapters, ServerError> {
    let local_channel = LocalChannel::new();
    let (mut channel_router, onebot_channel) =
        build_channel_router(config, &local_channel, storage_arc, time_source.clone())?;
    let sink = Arc::new(EngineSink(std::sync::OnceLock::new()));
    let budget = GlobalMediaBudget::default();
    let feishu = webhooks::assemble(
        &config.channels.feishu,
        storage_arc,
        time_source.clone(),
        sink.clone(),
        &mut channel_router,
        budget.clone(),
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
        let mut channel = QqOfficialChannel::new(
            q.clone(),
            QqOfficialDeps {
                secrets: storage_arc.clone(),
                clock: time_source.clone(),
                ingress: sink.clone(),
                images: Arc::new(ImageFetcher::new()),
                budget,
                revocations: storage_arc.clone(),
            },
        )?;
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
    time_source: Arc<dyn TimeSource>,
) -> Result<(ChannelRouter, Option<Arc<OneBotV11Channel>>), ServerError> {
    let mut router = ChannelRouter::new();
    router.register_outbound(
        "Synthetic Local Channel",
        Arc::new(local_channel.clone()) as Arc<dyn ChannelOutboundPort>,
        None,
    );
    let onebot = if config.channels.onebot_v11.enabled {
        let adapter = Arc::new(OneBotV11Channel::new(
            config.channels.onebot_v11.clone(),
            OneBotChannelDeps {
                secret_store: Some(Arc::clone(storage) as Arc<dyn SecretStore>),
                time_source,
                inbound_sink: None,
                image_fetcher: None,
            },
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
    let mode = if config.server.metrics_require_auth {
        MetricsAuthMode::RequireBearer
    } else {
        MetricsAuthMode::Public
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
    if let Some(binding) = &hooks.feishu {
        state = state.with_webhook(binding.channel.clone())?;
    }
    let metrics = MetricsProvider::builder()
        .with_prometheus()
        .map_err(|err| ServerError::Metrics(err.to_string()))?
        .build()
        .map_err(|err| ServerError::Metrics(err.to_string()))?;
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
    time_source: Arc<dyn TimeSource>,
) -> EngineRuntime {
    let guard = Arc::new(IngressGuard::new(
        IngressGuardConfig {
            max_inflight_turns: config.engine.max_inflight_turns,
            rate_limit_burst: config.engine.rate_limit_burst,
            rate_limit_refill_per_sec: config.engine.rate_limit_refill_per_sec,
            ..IngressGuardConfig::default()
        },
        Arc::clone(storage) as Arc<dyn AccessRuleRepo>,
        Arc::clone(storage) as Arc<dyn DedupRepo>,
    ));
    let engine_ports = Arc::new(EnginePorts {
        conversations: Arc::clone(storage) as Arc<dyn ConversationRepo>,
        memory: Arc::clone(storage) as Arc<dyn MemoryRepo>,
        llm: Arc::clone(providers) as Arc<dyn LlmProviderPort>,
        channels,
        tools: Some(Arc::clone(tool_registry) as Arc<dyn ToolRegistryPort>),
        time_source,
    });
    let pacing = ReplyPacingDefaults::from_engine_settings(&config.engine);
    let engine = EngineRuntime::with_ports(config.engine.clone(), pacing, guard, engine_ports);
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
    let runtime = builder
        .component(try_runtime_component_with_shutdown(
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
        ))?
        .build()?;
    Ok((runtime, shutdown_token, control_state))
}

/// Process entrypoint installing `AsterForge` panic & logging hooks and running `solend`.
///
/// # Errors
/// Returns [`ServerError`] when config, logging, storage, binding, or runtime execution fails.
pub async fn run_process(config_path: Option<&Path>) -> Result<(), ServerError> {
    let _outcome = install_panic_hook(PanicHookConfig::new(
        env!("CARGO_PKG_NAME"),
        env!("CARGO_PKG_VERSION"),
        env!("CARGO_PKG_REPOSITORY"),
    ));

    let env = env_overrides_from_process();
    let config = load_config_file(config_path, &env, PortPolicy::RequireExplicitPort)?;
    drop(env);
    let forge_logging = to_forge_logging_config(&config.logging);
    forge_logging
        .validate()
        .map_err(|err| ServerError::Logging(err.to_string()))?;

    let mut startup_notes = StartupNotes::without_config_file();
    if let Some(path) = config_path {
        startup_notes.info(format!("loaded configuration file: {}", path.display()));
    }
    let _logging_guard = Logging::from_config(&forge_logging)
        .init(startup_notes)
        .map_err(|err| ServerError::Logging(err.to_string()))?;

    let server = prepare_server_with_config_path(
        &config,
        Arc::new(SystemClock),
        StorageOpenOptions::default(),
        config_path,
    )
    .await?;
    let bound = server.local_addr();
    info!(listen_addr = %bound, version = env!("CARGO_PKG_VERSION"), "solend started");
    server.run().await
}

#[cfg(test)]
mod tests {
    use super::to_forge_logging_config;
    use aster_forge_logging::{LevelFilter, OutputConfig};
    use solen_core::config::{LogFormat, LogLevel, LogOutputConfig, LogRotation, LoggingSettings};
    use std::num::NonZeroU32;
    use std::path::PathBuf;

    #[test]
    fn maps_pure_logging_settings_to_forge_logging_config() {
        let mut settings = LoggingSettings {
            level: LogLevel::Debug,
            outputs: vec![
                LogOutputConfig::Console {
                    format: LogFormat::Text,
                },
                LogOutputConfig::File {
                    path: PathBuf::from("logs/solen.log"),
                    format: LogFormat::Json,
                    rotation: LogRotation::Hourly,
                    retention: NonZeroU32::new(7),
                },
            ],
            ..LoggingSettings::default()
        };
        settings
            .targets
            .insert("solen_engine".to_owned(), LogLevel::Trace);

        let mapped = to_forge_logging_config(&settings);
        assert_eq!(mapped.level, LevelFilter::Debug);
        assert_eq!(
            mapped.targets.get("solen_engine"),
            Some(&LevelFilter::Trace)
        );
        assert_eq!(mapped.outputs.len(), 2);
        assert!(matches!(
            mapped.outputs.get(1),
            Some(OutputConfig::File { .. })
        ));
        assert!(mapped.validate().is_ok());
    }
}

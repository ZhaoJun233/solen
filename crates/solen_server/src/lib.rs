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
use solen_channels::{ChannelRegistry, LocalChannel};
use solen_control::{ControlPlaneState, ReadinessState, build_router};
use solen_core::channel::ChannelKind;
use solen_core::config::{
    ConfigError, LogFormat, LogLevel, LogOutputConfig, LogRotation, LoggingSettings, PortPolicy,
    SolenConfig,
};
#[cfg(feature = "reminders")]
use solen_core::ports::ReminderStorePort;
use solen_core::ports::{
    AccessRuleRepo, ChannelOutboundPort, ConversationRepo, DedupRepo, LlmProviderPort, MemoryRepo,
    ReadinessProbe, SecretStore, ToolRegistryPort,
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
#[cfg(feature = "reminders")]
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

/// Prepared `solend` runtime bound to a TCP socket with live storage, providers, tools, and engine.
pub struct PreparedServer {
    local_addr: SocketAddr,
    runtime: AsterRuntime<HttpServiceFuture>,
    shutdown_token: CancellationToken,
    metrics: MetricsProvider,
    control_state: ControlPlaneState,
    storage: SolenStorage,
    engine: EngineRuntime,
    tool_registry: Arc<ToolRegistry>,
    #[cfg(feature = "reminders")]
    reminder_dispatcher: Option<Arc<ReminderDispatcher>>,
    #[cfg(feature = "reminders")]
    reminder_task: Option<(CancellationToken, JoinHandle<()>)>,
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
    pub const fn engine(&self) -> &EngineRuntime {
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
        let run_result = self.runtime.run().await;
        control_state.mark_ready(ReadinessState::NotReady);

        // Shutdown order: 1) ReminderDispatcher -> 2) Engine actors -> 3) MCP/ToolRegistry -> 4) SQLite WAL -> 5) Metrics.
        #[cfg(feature = "reminders")]
        if let Some((rem_cancel, rem_handle)) = self.reminder_task {
            rem_cancel.cancel();
            drop(tokio::time::timeout(Duration::from_secs(5), rem_handle).await);
        }

        self.engine.shutdown(self.shutdown_grace).await;
        self.tool_registry.shutdown().await;
        let storage_result = self.storage.checkpoint_and_close().await;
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
    let channels_reg = Arc::new(ChannelRegistry::baseline());
    let local_channel = LocalChannel::new();
    let tool_registry = Arc::new(
        build_tool_registry(
            &config.tools,
            BuiltinToolDeps {
                http: SsrfSafeHttpClient::new(),
                secret_store: Some(Arc::clone(&storage_arc) as Arc<dyn SecretStore>),
                memory_repo: Some(Arc::clone(&storage_arc) as Arc<dyn MemoryRepo>),
                #[cfg(feature = "reminders")]
                reminder_store: Some(Arc::clone(&storage_arc) as Arc<dyn ReminderStorePort>),
                time_source: Arc::clone(&time_source),
            },
        )
        .await?,
    );

    let mut outbound_map: BTreeMap<ChannelKind, Arc<dyn ChannelOutboundPort>> = BTreeMap::new();
    outbound_map.insert(
        ChannelKind::Local,
        Arc::new(local_channel.clone()) as Arc<dyn ChannelOutboundPort>,
    );
    let engine = build_engine_runtime(
        config,
        &storage_arc,
        &providers,
        &tool_registry,
        outbound_map.clone(),
        Arc::clone(&time_source),
    );

    let probes: Vec<Arc<dyn ReadinessProbe>> = vec![
        Arc::clone(&storage_arc) as Arc<dyn ReadinessProbe>,
        Arc::clone(&providers) as Arc<dyn ReadinessProbe>,
        Arc::clone(&channels_reg) as Arc<dyn ReadinessProbe>,
        Arc::clone(&tool_registry) as Arc<dyn ReadinessProbe>,
        Arc::new(engine.clone()) as Arc<dyn ReadinessProbe>,
    ];
    let control_state =
        ControlPlaneState::with_probes(env!("CARGO_PKG_VERSION"), Arc::clone(&time_source), probes);

    let (local_addr, runtime, shutdown_token, metrics) =
        match setup_http_plane(config, &control_state) {
            Ok(parts) => parts,
            Err(err) => {
                // Guarantee stdio MCP child process trees and engine background tasks are torn
                // down cleanly if HTTP metrics or TCP bind fails during startup.
                tool_registry.shutdown().await;
                engine.shutdown(Duration::from_secs(1)).await;
                return Err(err);
            }
        };

    #[cfg(feature = "reminders")]
    let reminders = spawn_optional_reminders(
        config,
        &storage_arc,
        outbound_map,
        time_source,
        &shutdown_token,
    );

    Ok(PreparedServer {
        local_addr,
        runtime,
        shutdown_token,
        metrics,
        control_state,
        storage,
        engine,
        tool_registry,
        #[cfg(feature = "reminders")]
        reminder_dispatcher: reminders.dispatcher,
        #[cfg(feature = "reminders")]
        reminder_task: reminders.task,
        local_channel,
        shutdown_grace: Duration::from_secs(config.engine.shutdown_grace_secs.max(1)),
    })
}

fn setup_http_plane(
    config: &SolenConfig,
    control_state: &ControlPlaneState,
) -> Result<
    (
        SocketAddr,
        AsterRuntime<HttpServiceFuture>,
        CancellationToken,
        MetricsProvider,
    ),
    ServerError,
> {
    let metrics = MetricsProvider::builder()
        .with_prometheus()
        .map_err(|err| ServerError::Metrics(err.to_string()))?
        .build()
        .map_err(|err| ServerError::Metrics(err.to_string()))?;
    let listener = bind_tcp_listener(config.server.socket_addr()?)?;
    let local_addr = listener.local_addr()?;
    let (runtime, shutdown_token) =
        build_http_runtime(listener, control_state.clone(), metrics.clone())?;
    Ok((local_addr, runtime, shutdown_token, metrics))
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
    let engine = EngineRuntime::with_ports(
        config.engine.clone(),
        ReplyPacingDefaults::default(),
        guard,
        engine_ports,
    );
    let reaper_interval_secs = u64::try_from(
        config
            .engine
            .actor_idle_evict_secs
            .saturating_div(2)
            .clamp(1, 60),
    )
    .unwrap_or(60);
    engine.start_idle_reaper(Duration::from_secs(reaper_interval_secs));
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
    shutdown_token: &CancellationToken,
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
    let rem_cancel = shutdown_token.child_token();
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
    control_state: ControlPlaneState,
    metrics: MetricsProvider,
) -> Result<(AsterRuntime<HttpServiceFuture>, CancellationToken), ServerError> {
    let router = build_router(control_state.clone(), metrics);
    let ready_flag = control_state;
    let builder = AsterRuntime::builder();
    let shutdown_token = builder.shutdown_token().clone();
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
                        ready_flag.mark_ready(ReadinessState::NotReady);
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
    Ok((runtime, shutdown_token))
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

    let server = prepare_server(&config, Arc::new(SystemClock)).await?;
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

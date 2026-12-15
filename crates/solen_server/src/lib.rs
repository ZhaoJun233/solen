//! Layer 3 composition root for the `solend` daemon.
//!
//! Assembles all Layer 0–2 crates (`solen_core`, `solen_storage`, `solen_providers`,
//! `solen_channels`, `solen_plugins`, `solen_engine`, `solen_control`), installs panic and
//! logging hooks via `AsterForge`, and drives the headless Axum HTTP listener inside
//! `AsterRuntime` with deterministic graceful shutdown.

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
use solen_channels::ChannelRegistry;
use solen_control::{ControlPlaneState, ReadinessState, build_router};
use solen_core::config::{
    ConfigError, LogFormat, LogLevel, LogOutputConfig, LogRotation, LoggingSettings, PortPolicy,
    SolenConfig,
};
use solen_core::ports::ReadinessProbe;
use solen_engine::EngineRuntime;
use solen_plugins::PluginHostState;
use solen_providers::ProviderRouter;
use solen_storage::{ConfigLoadError, StorageLayout, env_overrides_from_process, load_config_file};
use thiserror::Error;
use tokio::net::TcpListener;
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

/// Prepared `solend` runtime bound to a TCP socket and ready to run.
pub struct PreparedServer {
    local_addr: SocketAddr,
    runtime: AsterRuntime<HttpServiceFuture>,
    shutdown_token: CancellationToken,
    metrics: MetricsProvider,
    control_state: ControlPlaneState,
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

    /// Runs `AsterRuntime` until termination signal or cancellation, then drains metrics.
    ///
    /// # Errors
    /// Returns [`ServerError`] if the HTTP server, runtime lifecycle, or metrics shutdown fails.
    pub async fn run(self) -> Result<(), ServerError> {
        let control_state = self.control_state;
        let run_result = self.runtime.run().await;
        control_state.mark_ready(ReadinessState::NotReady);
        let metrics_result = self
            .metrics
            .shutdown(Duration::from_secs(5))
            .await
            .map_err(|err| ServerError::Metrics(err.to_string()));
        let http_result = run_result?;
        http_result?;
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

/// Prepares all subsystems, binds the HTTP listener, and constructs `AsterRuntime`.
///
/// # Errors
/// Returns [`ServerError`] on invalid address, socket bind failure, or metrics init failure.
pub fn prepare_server(
    config: &SolenConfig,
    time_source: Arc<dyn TimeSource>,
) -> Result<PreparedServer, ServerError> {
    let storage = StorageLayout::from_config(&config.storage);
    let providers = ProviderRouter::new();
    let channels = ChannelRegistry::baseline();
    let plugins = PluginHostState::new();
    let engine = EngineRuntime::new();

    let all_ready = storage.is_ready()
        && providers.is_ready()
        && channels.is_ready()
        && plugins.is_ready()
        && engine.is_ready();

    let control_state = ControlPlaneState::new(env!("CARGO_PKG_VERSION"), time_source);
    control_state.mark_ready(if all_ready {
        ReadinessState::Ready
    } else {
        ReadinessState::NotReady
    });

    let metrics = MetricsProvider::builder()
        .with_prometheus()
        .map_err(|err| ServerError::Metrics(err.to_string()))?
        .build()
        .map_err(|err| ServerError::Metrics(err.to_string()))?;

    let address = config.server.socket_addr()?;

    let std_listener = std::net::TcpListener::bind(address)?;
    std_listener.set_nonblocking(true)?;
    let local_addr = std_listener.local_addr()?;
    let listener = TcpListener::from_std(std_listener)?;

    let router = build_router(control_state.clone(), metrics.clone());
    let ready_flag = control_state.clone();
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

    Ok(PreparedServer {
        local_addr,
        runtime,
        shutdown_token,
        metrics,
        control_state,
    })
}

/// Process entrypoint installing `AsterForge` panic & logging hooks and running `solend`.
///
/// # Errors
/// Returns [`ServerError`] when config, logging, binding, or runtime execution fails.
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

    let server = prepare_server(&config, Arc::new(SystemClock))?;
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

//! Layer 3 composition root for the `solend` daemon.
//!
//! Assembles all Layer 0–2 crates (`solen_core`, `solen_storage`, `solen_providers`,
//! `solen_channels`, `solen_plugins`, `solen_engine`, `solen_control`), installs panic and
//! logging hooks via `AsterForge`, wires live `ReadinessProbe` aggregation, and drives the
//! headless Axum HTTP listener inside `AsterRuntime` with deterministic shutdown and
//! `PRAGMA wal_checkpoint(TRUNCATE)`.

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
#[cfg(unix)]
mod doctor_probe;
mod logging_config;
mod provider_wiring;
mod reload;
mod runtime;
mod runtime_metrics;
mod shutdown_join;
mod startup_audit;
#[cfg(unix)]
mod uds;
mod webhooks;

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use aster_forge_logging::{Logging, StartupNotes, info};
use aster_forge_metrics::MetricsProvider;
use aster_forge_panic::{PanicHookConfig, install_panic_hook};
use aster_forge_runtime::AsterRuntimeError;
use aster_forge_utils::time::{SystemClock, TimeSource};
use solen_channels::{ChannelRouter, LocalChannel, OneBotV11Channel};
use solen_control::{ControlPlaneState, ReadinessState};
use solen_core::config::{ConfigError, EnvOverrides, SolenConfig};
use solen_core::error::SolenError;
use solen_engine::EngineRuntime;
#[cfg(feature = "reminders")]
use solen_engine::ReminderDispatcher;
use solen_plugins::{PluginHostBuildError, ToolRegistry};
use solen_providers::ProviderBuildError;
use solen_storage::{
    ConfigLoadError, SolenStorage, StorageError, StorageOpenOptions, env_overrides_from_process,
    load_config_file,
};
use thiserror::Error;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub use logging_config::to_forge_logging_config;
use runtime::{HttpServiceFuture, RuntimeClocks};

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
    /// Local UDS IPC directory/socket setup or security validation failed.
    #[error("local IPC setup failed: {0}")]
    LocalIpc(String),
}

/// Prepared `solend` runtime bound to a TCP socket with live storage, providers, tools, and engine.
pub struct PreparedServer {
    local_addr: SocketAddr,
    runtime: aster_forge_runtime::AsterRuntime<HttpServiceFuture>,
    shutdown_token: CancellationToken,
    metrics: MetricsProvider,
    control_state: ControlPlaneState,
    reload: Arc<reload::ReloadGate>,
    storage: SolenStorage,
    engine: Arc<EngineRuntime>,
    tool_registry: Arc<ToolRegistry>,
    #[cfg(feature = "reminders")]
    reminder_dispatcher: Option<Arc<ReminderDispatcher>>,
    #[cfg(feature = "reminders")]
    reminder_task: Option<(CancellationToken, JoinHandle<()>)>,
    feishu_ws: Option<Arc<solen_channels::feishu::ws::FeishuWs>>,
    bot_refresh: Option<webhooks::Refresh>,
    onebot_channel: Option<Arc<OneBotV11Channel>>,
    onebot_forward_task: Option<(CancellationToken, JoinHandle<()>)>,
    budget_pruner: Option<provider_wiring::BudgetPruner>,
    channel_router: ChannelRouter,
    local_channel: LocalChannel,
    shutdown_grace: Duration,
    #[cfg(unix)]
    local_ipc: Option<uds::LocalIpcRuntime>,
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

    /// Runs `AsterRuntime` until termination signal or cancellation, then stops UDS IPC, the
    /// reminder dispatcher, drains engine actors, shuts down MCP sessions/subprocesses, checkpoints
    /// `SQLite` WAL (`PRAGMA wal_checkpoint(TRUNCATE)`), and shuts down metrics.
    ///
    /// # Errors
    /// Returns [`ServerError`] if the HTTP server, runtime lifecycle, checkpoint, or metrics shutdown fails.
    pub async fn run(self) -> Result<(), ServerError> {
        let control_state = self.control_state;
        let refresh = self.bot_refresh.map(webhooks::Refresh::spawn);
        let connection = self
            .feishu_ws
            .map(|client| webhooks::LongConnection::start(&client, &self.shutdown_token));
        let run_result = self.runtime.run().await;
        let shutdown_started = tokio::time::Instant::now();
        self.shutdown_token.cancel();
        #[cfg(unix)]
        if let Some(local_ipc) = self.local_ipc {
            local_ipc.stop().await;
        }
        control_state.mark_ready(ReadinessState::NotReady);
        // Release webhook adapters stuck in first-permission reads before draining leases.
        self.engine.cancel_admission();
        if let Some(connection) = connection {
            connection.stop().await;
        }
        control_state.drain_channel_ingress().await;
        self.reload.drain().await;

        // Shutdown order: HTTP -> UDS -> OneBot forward -> reminders/pruner -> engine -> tools -> WAL -> metrics.
        if let Some(handle) = refresh {
            shutdown_join::observe_join(handle.await, "bot_refresh");
        }
        if let Some((ob_cancel, ob_handle)) = self.onebot_forward_task {
            ob_cancel.cancel();
            shutdown_join::observe_join(ob_handle.await, "onebot_forward");
        }
        #[cfg(feature = "reminders")]
        if let Some((rem_cancel, rem_handle)) = self.reminder_task {
            rem_cancel.cancel();
            shutdown_join::observe_join(rem_handle.await, "reminder_dispatch");
        }
        if let Some(pruner) = self.budget_pruner {
            pruner.stop().await;
        }

        self.engine.shutdown(self.shutdown_grace).await;
        self.tool_registry.shutdown().await;
        // Engage the irreversible storage gate before waiting so surviving leases cannot use storage.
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
                    status = "shutdown_timeout",
                    "storage close incomplete within shutdown grace; close gate engaged, checkpoint or pool closure still pending"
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

/// Prepares the normal runtime with separate UTC and elapsed-time sources.
///
/// # Errors
/// Returns the same validation and startup errors as [`prepare_server_with_storage_options`].
pub async fn prepare_server_with_clocks(
    config: &SolenConfig,
    wall: Arc<dyn TimeSource>,
    monotonic: Arc<dyn solen_core::ports::MonotonicClock>,
    storage_options: StorageOpenOptions,
) -> Result<PreparedServer, ServerError> {
    runtime::prepare(
        config,
        RuntimeClocks { wall, monotonic },
        storage_options,
        None,
        runtime::Synthetic::default(),
    )
    .await
}

/// Bind a file-only configuration for subsequent MCP-only reloads.
///
/// # Errors
/// Returns a configuration, storage, adapter, or startup failure.
pub async fn prepare_server_with_config_path(
    config: &SolenConfig,
    time_source: Arc<dyn TimeSource>,
    storage_options: StorageOpenOptions,
    config_path: Option<&Path>,
) -> Result<PreparedServer, ServerError> {
    runtime::prepare(
        config,
        RuntimeClocks::new(time_source),
        storage_options,
        config_path.map(|path| reload::ReloadSource::new(path, EnvOverrides::default())),
        runtime::Synthetic::default(),
    )
    .await
}

/// Exercise the daemon with an in-process Feishu service and the normal security policy.
#[doc(hidden)]
#[cfg(any(test, feature = "test-support"))]
pub async fn prepare_server_with_synthetic_feishu(
    config: &SolenConfig,
    time_source: Arc<dyn TimeSource>,
    storage_options: StorageOpenOptions,
    api: Arc<dyn solen_channels::feishu::SyntheticApi>,
) -> Result<PreparedServer, ServerError> {
    runtime::prepare(
        config,
        RuntimeClocks::new(time_source),
        storage_options,
        None,
        runtime::Synthetic {
            feishu: Some(api),
            ..runtime::Synthetic::default()
        },
    )
    .await
}

/// Exercise the real webhook and actor pipeline with an in-process QQ service.
#[doc(hidden)]
#[cfg(any(test, feature = "test-support"))]
pub async fn prepare_server_with_synthetic_qq(
    config: &SolenConfig,
    time_source: Arc<dyn TimeSource>,
    storage_options: StorageOpenOptions,
    api: Arc<dyn solen_channels::qq_official::SyntheticApi>,
) -> Result<PreparedServer, ServerError> {
    runtime::prepare(
        config,
        RuntimeClocks::new(time_source),
        storage_options,
        None,
        runtime::Synthetic {
            qq: Some(api),
            ..runtime::Synthetic::default()
        },
    )
    .await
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
    let config = load_config_file(
        config_path,
        &env,
        solen_core::config::PortPolicy::RequireExplicitPort,
    )?;
    solen_providers::validate_provider_urls(&config.providers)?;
    let reload_source = config_path.map(|path| reload::ReloadSource::new(path, env));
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

    let server = runtime::prepare(
        &config,
        RuntimeClocks::new(Arc::new(SystemClock)),
        StorageOpenOptions::default(),
        reload_source,
        runtime::Synthetic::default(),
    )
    .await?;
    let bound = server.local_addr();
    info!(
        listen_addr = %bound,
        version = env!("CARGO_PKG_VERSION"),
        sqlite_writer_busy_timeout_ms = 15_000,
        sqlite_reader_busy_timeout_ms = 5_000,
        "solend started"
    );
    server.run().await
}

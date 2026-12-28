use solen_core::{
    config::{EnvOverrides, PortPolicy},
    error::SolenError,
    ports::{ControlPortError as Error, ReloadResult, SecretStore, ToolRegistryPort},
};
use solen_plugins::{
    SsrfSafeHttpClient, ToolRegistry, ToolRegistryError, connect_mcp_providers_until_shutdown,
};
use solen_storage::load_config_file;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

const CANCELLED: Error = Error::Domain(SolenError::Cancelled {
    component: "reload",
});
const COOLDOWN: Duration = Duration::from_secs(2);
pub(super) struct ReloadSource {
    path: PathBuf,
    env: EnvOverrides,
}

impl ReloadSource {
    pub(super) fn new(path: &Path, mut env: EnvOverrides) -> Self {
        // Configuration validation never needs the startup-only bearer credential.
        env.control_token = None;
        Self {
            path: path.to_owned(),
            env,
        }
    }
}

#[derive(Default)]
pub(super) struct ReloadGate {
    active: Arc<Mutex<()>>,
    last: Mutex<Option<Instant>>,
    mcp_configured_enabled: Arc<AtomicUsize>,
}
impl ReloadGate {
    pub(super) fn new(mcp_configured_enabled: usize) -> Self {
        Self {
            active: Arc::default(),
            last: Mutex::new(None),
            mcp_configured_enabled: Arc::new(AtomicUsize::new(mcp_configured_enabled)),
        }
    }

    /// Shared counter of enabled MCP servers in the applied configuration; updated only after a
    /// successful registry swap so online diagnostics never compare live providers to stale config.
    #[cfg(unix)]
    pub(super) fn mcp_configured_enabled(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.mcp_configured_enabled)
    }

    pub(super) async fn drain(&self) {
        drop(self.active.lock().await);
    }
    pub(super) async fn run(
        &self,
        source: Option<Arc<ReloadSource>>,
        tools: Arc<ToolRegistry>,
        store: Arc<dyn SecretStore>,
        shutdown: CancellationToken,
    ) -> Result<ReloadResult, Error> {
        if shutdown.is_cancelled() {
            return Err(CANCELLED);
        }
        let guard = self
            .active
            .clone()
            .try_lock_owned()
            .map_err(|_err| Error::Conflict {
                code: "reload_in_progress",
                message: "Reload already in progress".into(),
            })?;
        let source = source.ok_or_else(|| Error::InvalidRequest {
            code: "config_file_not_configured",
            message: "No configuration file bound".into(),
        })?;
        {
            let mut last = self.last.lock().await;
            if last.is_some_and(|t| t.elapsed() < COOLDOWN) {
                return Err(Error::RateLimited {
                    code: "reload_rate_limited",
                    retry_after_secs: COOLDOWN.as_secs(),
                });
            }
            *last = Some(Instant::now());
        }
        let mcp_configured_enabled = Arc::clone(&self.mcp_configured_enabled);
        // A disconnected HTTP client must not strand a candidate or interrupt retirement.
        tokio::spawn(async move {
            let _guard = guard;
            reload(source, tools, store, shutdown, mcp_configured_enabled).await
        })
        .await
        .map_err(|_err| internal())?
    }
}
fn internal() -> Error {
    Error::Domain(SolenError::Internal {
        component: "reload",
        detail: "Reload worker failed".into(),
    })
}
async fn reload(
    source: Arc<ReloadSource>,
    tools: Arc<ToolRegistry>,
    store: Arc<dyn SecretStore>,
    shutdown: CancellationToken,
    mcp_configured_enabled: Arc<AtomicUsize>,
) -> Result<ReloadResult, Error> {
    let read = tokio::task::spawn_blocking(move || {
        load_config_file(
            Some(&source.path),
            &source.env,
            PortPolicy::RequireExplicitPort,
        )
    });
    let config = shutdown
        .run_until_cancelled(read)
        .await
        .ok_or(CANCELLED)?
        .map_err(|_err| internal())?
        .map_err(|_err| Error::InvalidRequest {
            code: "invalid_request",
            message: "Invalid configuration".into(),
        })?;
    let enabled_configured = config
        .tools
        .mcp_servers
        .iter()
        .filter(|server| server.enabled)
        .count();
    let candidates = connect_mcp_providers_until_shutdown(
        &config.tools.mcp_servers,
        &SsrfSafeHttpClient::new(),
        Some(&store),
        &shutdown,
    )
    .await
    .map_err(|_err| {
        if shutdown.is_cancelled() {
            CANCELLED
        } else {
            Error::Domain(SolenError::Transient {
                component: "reload",
                detail: "MCP connection or catalog discovery failed".into(),
            })
        }
    })?;
    if shutdown.is_cancelled() {
        for provider in candidates {
            provider.shutdown().await;
        }
        return Err(CANCELLED);
    }
    let retired_mcp_providers = tools.mcp_provider_count();
    let mcp_servers_active = candidates.len();
    tools
        .reload_mcp_providers(candidates)
        .await
        .map_err(|err| match err {
            ToolRegistryError::DuplicateToolName { .. } => Error::Conflict {
                code: "duplicate_tool_name",
                message: "Duplicate tool name".into(),
            },
            ToolRegistryError::TooManyTools { .. }
            | ToolRegistryError::DescriptionTooLong { .. } => Error::InvalidRequest {
                code: "invalid_request",
                message: "Invalid tool descriptors".into(),
            },
            ToolRegistryError::LockPoisoned | ToolRegistryError::GenerationExhausted => internal(),
        })?;
    mcp_configured_enabled.store(enabled_configured, Ordering::Release);
    Ok(ReloadResult {
        reloaded: true,
        provider_count: tools.provider_count(),
        tool_count: tools.tool_count(),
        mcp_servers_active,
        retired_mcp_providers,
    })
}

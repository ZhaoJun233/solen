use solen_core::{
    config::{EnvOverrides, PortPolicy},
    error::SolenError,
    ports::{ControlPortError as Error, ReloadResult, SecretStore, ToolRegistryPort},
};
use solen_plugins::{
    SsrfSafeHttpClient, ToolRegistry, ToolRegistryError, connect_mcp_providers_until_shutdown,
};
use solen_storage::load_config_file;
use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

const CANCELLED: Error = Error::Domain(SolenError::Cancelled {
    component: "reload",
});
const COOLDOWN: Duration = Duration::from_secs(2);
#[derive(Default)]
pub(super) struct ReloadGate {
    active: Arc<Mutex<()>>,
    last: Mutex<Option<Instant>>,
}
impl ReloadGate {
    pub(super) async fn drain(&self) {
        drop(self.active.lock().await);
    }
    pub(super) async fn run(
        &self,
        path: Option<PathBuf>,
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
        let path = path.ok_or_else(|| Error::InvalidRequest {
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
        // A disconnected HTTP client must not strand a candidate or interrupt retirement.
        tokio::spawn(async move {
            let _guard = guard;
            reload(path, tools, store, shutdown).await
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
    path: PathBuf,
    tools: Arc<ToolRegistry>,
    store: Arc<dyn SecretStore>,
    shutdown: CancellationToken,
) -> Result<ReloadResult, Error> {
    let read = tokio::task::spawn_blocking(move || {
        load_config_file(
            Some(&path),
            &EnvOverrides::default(),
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
                detail: "MCP connection failed".into(),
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
    Ok(ReloadResult {
        reloaded: true,
        provider_count: tools.provider_count(),
        tool_count: tools.tool_count(),
        mcp_servers_active,
        retired_mcp_providers,
    })
}

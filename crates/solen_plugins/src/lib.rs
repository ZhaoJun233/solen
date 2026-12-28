//! Layer 1 unified `ToolProvider` extension host for Solen (RFC 0002).
//!
//! Provides:
//! - [`SsrfSafeHttpClient`]: pre-connect DNS + all-IP CIDR blocking + DNS pinning + manual redirect validation
//! - [`ToolRegistry`]: unified `ToolRegistryPort` with uniqueness checks, timeout clamping, cancellation,
//!   UTF-8-safe 24 KiB truncation, and atomic MCP hot-reload
//! - [`McpHttpProvider`] and optional [`McpStdioProvider`]: standard JSON-RPC 2.0 MCP clients
//! - [`BuiltinToolsProvider`]: feature-gated `websearch`, `fetch_doc`, `memory_write`, and `reminder` tools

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

pub mod builtin;
pub mod html;
mod mcp_discovery;
pub mod mcp_http;
#[cfg(test)]
mod mcp_http_timeout_tests;
#[cfg(feature = "mcp-stdio")]
pub mod mcp_stdio;
pub mod registry;
#[cfg(test)]
mod registry_audit_tests;
pub mod ssrf;
#[cfg(test)]
mod ssrf_redirect_tests;
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub mod test_support;

use std::sync::Arc;

use solen_core::config::{McpServerConfig, McpTransportConfig, ToolsConfig};
use solen_core::error::SolenError;
use solen_core::ports::{ReadinessProbe, SecretStore, ToolProvider};
use thiserror::Error;

pub use builtin::{BuiltinToolDeps, BuiltinToolsProvider};
pub use mcp_http::{MAX_MCP_HTTP_RESPONSE_BYTES, McpHttpProvider};
#[cfg(feature = "mcp-stdio")]
pub use mcp_stdio::{DEFAULT_MAX_STDIO_FRAME_BYTES, McpStdioProvider};
pub use registry::{
    MAX_TOOL_DESCRIPTION_CHARS, MAX_TOOLS_PER_PROVIDER, ToolRegistry, ToolRegistryError,
};
pub use solen_core::ports::MAX_TOOL_OUTPUT_BYTES;
pub use ssrf::{
    DEFAULT_MAX_HTTP_BODY_BYTES, DEFAULT_MAX_REDIRECTS, DnsResolver, SsrfError, SsrfRequest,
    SsrfResponse, SsrfSafeHttpClient, TokioDnsResolver, validate_public_ip,
};
#[cfg(any(test, feature = "test-support"))]
pub use ssrf::{SsrfTestHop, SsrfTestHopReply, TestHttpTransport};

/// Supported tool extension backends behind Layer 0 [`solen_core::ports::ToolProvider`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolBackendKind {
    /// Compiled-in Rust native core tool (`websearch`, `fetch_doc`, `memory_write`, `reminder`).
    RustNativeTool,
    /// Remote Streamable HTTP MCP server (SSRF-guarded, write-only Bearer auth).
    McpStreamableHttp,
    /// Local stdio MCP server managed via isolated env and OS process-tree containment.
    McpStdio,
}

/// Errors raised while assembling the unified [`ToolRegistry`] from static configuration.
#[derive(Debug, Error)]
pub enum PluginHostBuildError {
    /// Failed to connect or initialize an external MCP server.
    #[error("failed to initialize MCP server '{server_id}': {source}")]
    McpConnect {
        /// Offending MCP server ID.
        server_id: String,
        /// Underlying domain error.
        #[source]
        source: SolenError,
    },
    /// Registry validation failed (for example duplicate tool name across providers).
    #[error(transparent)]
    Registry(#[from] ToolRegistryError),
}

/// Connects all enabled MCP servers declared in `servers` and returns ready [`ToolProvider`] handles.
///
/// # Errors
/// Returns [`PluginHostBuildError::McpConnect`] if any enabled MCP server fails handshake or SSRF checks.
pub async fn connect_mcp_providers(
    servers: &[McpServerConfig],
    http: &SsrfSafeHttpClient,
    secret_store: Option<&Arc<dyn SecretStore>>,
) -> Result<Vec<Arc<dyn ToolProvider>>, PluginHostBuildError> {
    connect_mcp_providers_until_shutdown(
        servers,
        http,
        secret_store,
        &tokio_util::sync::CancellationToken::new(),
    )
    .await
}

/// Build a candidate set and close every partial session on cancellation or failure.
///
/// # Errors
/// Returns the first failed handshake or cancellation.
pub async fn connect_mcp_providers_until_shutdown(
    servers: &[McpServerConfig],
    http: &SsrfSafeHttpClient,
    secret_store: Option<&Arc<dyn SecretStore>>,
    shutdown: &tokio_util::sync::CancellationToken,
) -> Result<Vec<Arc<dyn ToolProvider>>, PluginHostBuildError> {
    let mut connected: Vec<Arc<dyn ToolProvider>> = Vec::new();
    for server in servers {
        if !server.enabled {
            continue;
        }
        let provider = connect_one(server, http, secret_store, shutdown).await;
        match provider {
            Ok(provider) => connected.push(provider),
            Err(err) => {
                for prior in connected {
                    prior.shutdown().await;
                }
                return Err(err);
            }
        }
    }
    Ok(connected)
}
async fn connect_one(
    server: &McpServerConfig,
    http: &SsrfSafeHttpClient,
    secret_store: Option<&Arc<dyn SecretStore>>,
    shutdown: &tokio_util::sync::CancellationToken,
) -> Result<Arc<dyn ToolProvider>, PluginHostBuildError> {
    let provider: Arc<dyn ToolProvider> = match &server.transport {
        McpTransportConfig::StreamableHttp { .. } => {
            let p = McpHttpProvider::connect_until_shutdown(
                server,
                http.clone(),
                secret_store,
                shutdown,
            )
            .await
            .map_err(|source| PluginHostBuildError::McpConnect {
                server_id: server.id.clone(),
                source,
            })?;
            Arc::new(p)
        }
        McpTransportConfig::Stdio { .. } => {
            #[cfg(feature = "mcp-stdio")]
            {
                let p = shutdown
                    .run_until_cancelled(McpStdioProvider::connect(server, secret_store))
                    .await
                    .unwrap_or(Err(SolenError::Cancelled {
                        component: "mcp_stdio",
                    }))
                    .map_err(|source| PluginHostBuildError::McpConnect {
                        server_id: server.id.clone(),
                        source,
                    })?;
                Arc::new(p)
            }
            #[cfg(not(feature = "mcp-stdio"))]
            {
                return Err(PluginHostBuildError::McpConnect {
                    server_id: server.id.clone(),
                    source: SolenError::Permanent {
                        component: "plugins",
                        detail: "mcp-stdio feature is disabled in this build".to_owned(),
                    },
                });
            }
        }
    };
    Ok(provider)
}

/// Builds a live [`ToolRegistry`] combining enabled built-in Rust tools and configured MCP servers.
///
/// # Errors
/// Returns [`PluginHostBuildError`] if an enabled MCP server fails initialization or tool names collide.
pub async fn build_tool_registry(
    config: &ToolsConfig,
    deps: BuiltinToolDeps,
) -> Result<ToolRegistry, PluginHostBuildError> {
    let mcp_providers =
        connect_mcp_providers(&config.mcp_servers, &deps.http, deps.secret_store.as_ref()).await?;
    let builtin = Arc::new(BuiltinToolsProvider::new(config.clone(), deps));
    let mut builtins: Vec<Arc<dyn ToolProvider>> = Vec::new();
    if !builtin.list_tools().is_empty() {
        builtins.push(builtin);
    }
    match ToolRegistry::with_providers(config, builtins, mcp_providers.clone()) {
        Ok(reg) => Ok(reg),
        Err(err) => {
            for provider in mcp_providers {
                provider.shutdown().await;
            }
            Err(PluginHostBuildError::Registry(err))
        }
    }
}

/// Minimal readiness wrapper retained for compatibility with Phase 0.5 callers.
#[derive(Debug, Clone, Default)]
pub struct PluginHostState {
    registered_providers: usize,
}

impl PluginHostState {
    /// Creates an empty tool host state with zero auto-network discovery.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            registered_providers: 0,
        }
    }

    /// Returns the number of registered tool providers.
    #[must_use]
    pub const fn registered_providers(&self) -> usize {
        self.registered_providers
    }
}

impl ReadinessProbe for PluginHostState {
    fn component_name(&self) -> &'static str {
        "plugins"
    }

    fn is_ready(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_TOOL_OUTPUT_BYTES, MAX_TOOLS_PER_PROVIDER, PluginHostState, ToolBackendKind};
    use solen_core::ports::ReadinessProbe;

    #[test]
    fn defaults_to_zero_external_providers_and_locks_output_limits() {
        let host = PluginHostState::new();
        assert_eq!(host.registered_providers(), 0);
        assert!(host.is_ready());
        assert_eq!(MAX_TOOL_OUTPUT_BYTES, 24_576);
        assert_eq!(MAX_TOOLS_PER_PROVIDER, 64);
        assert_ne!(
            ToolBackendKind::RustNativeTool,
            ToolBackendKind::McpStreamableHttp
        );
    }
}

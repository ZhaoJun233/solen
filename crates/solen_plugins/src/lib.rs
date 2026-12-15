//! Layer 1 unified `ToolProvider` extension host for Solen (RFC 0002).
//!
//! Prioritizes focused Rust-native tools (`websearch`, `fetch_doc`, optional `reminder`) and
//! SSRF-guarded standard MCP clients (Streamable HTTP / optional stdio). Legacy marketplace
//! staging, sandbox UI iframes, and private Python v2 workers are retired/deferred.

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

use solen_core::ports::ReadinessProbe;

/// Default hard ceiling for a single tool response payload in bytes (`24 KiB`).
pub const MAX_TOOL_OUTPUT_BYTES: usize = 24 * 1024;
/// Maximum declared tools per external MCP server.
pub const MAX_TOOLS_PER_PROVIDER: usize = 64;

/// Supported tool extension backends behind Layer 0 [`solen_core::ports::ToolProvider`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolBackendKind {
    /// Compiled-in Rust native core tool (for example `websearch`, `fetch_doc`, `reminder`).
    RustNativeTool,
    /// Remote or local Streamable HTTP MCP server (SSRF-guarded, write-only Bearer auth).
    McpStreamableHttp,
    /// Local stdio MCP server managed via controlled child process isolation.
    McpStdio,
}

/// Tool host registry (zero unconfigured external MCP servers by default, Fail-Closed).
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

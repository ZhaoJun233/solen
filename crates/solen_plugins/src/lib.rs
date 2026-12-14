//! Layer 1 dual-track CLR-free plugin host contracts.
//!
//! Supports language-agnostic out-of-process JSON-RPC 2.0 workers (wire-compatible with legacy
//! Python API 2), Streamable HTTP MCP servers, and Rust-native feature modules.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::unimplemented,
        clippy::todo
    )
)]

use solen_core::ports::ReadinessProbe;

/// Wire protocol version matching legacy Python Worker `ApiVersion: 2`.
pub const WORKER_PROTOCOL_VERSION: u32 = 1;
/// Maximum NDJSON frame size in bytes (512 KiB).
pub const WORKER_MAX_FRAME_BYTES: usize = 512 * 1024;
/// Maximum declared tools per worker package.
pub const WORKER_MAX_TOOLS: usize = 64;

/// Supported CLR-free plugin runtime classes in Solen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluginRuntimeKind {
    /// Out-of-process stdio NDJSON JSON-RPC 2.0 worker (Python or Rust binary).
    OutOfProcessV2,
    /// Remote or local Streamable HTTP MCP server.
    McpStreamableHttp,
    /// Compiled-in Rust native feature module (replacement for legacy `.NET` official presets).
    RustNativeFeature,
}

/// Plugin host registry (0 preinstalled third-party plugins by default, Fail-Closed).
#[derive(Debug, Clone, Default)]
pub struct PluginHostState {
    installed_count: usize,
}

impl PluginHostState {
    /// Creates an empty plugin host state with zero auto-network discovery.
    #[must_use]
    pub const fn new() -> Self {
        Self { installed_count: 0 }
    }

    /// Returns the number of installed plugin packages.
    #[must_use]
    pub const fn installed_count(&self) -> usize {
        self.installed_count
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
    use super::{
        PluginHostState, PluginRuntimeKind, WORKER_MAX_FRAME_BYTES, WORKER_MAX_TOOLS,
        WORKER_PROTOCOL_VERSION,
    };
    use solen_core::ports::ReadinessProbe;

    #[test]
    fn defaults_to_zero_preinstalled_and_locks_wire_limits() {
        let host = PluginHostState::new();
        assert_eq!(host.installed_count(), 0);
        assert!(host.is_ready());
        assert_eq!(WORKER_PROTOCOL_VERSION, 1);
        assert_eq!(WORKER_MAX_FRAME_BYTES, 524_288);
        assert_eq!(WORKER_MAX_TOOLS, 64);
        assert_ne!(
            PluginRuntimeKind::OutOfProcessV2,
            PluginRuntimeKind::RustNativeFeature
        );
    }
}

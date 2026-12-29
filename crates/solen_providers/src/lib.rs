//! Layer 1 multi-provider LLM HTTP/SSE streaming clients, logical model routing, and three-state
//! circuit breakers.
//!
//! Isolated from `solen_engine` (Layer 2) so core Bot orchestration remains 100% network-free
//! and deterministic under unit tests.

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

mod breaker;
mod budget_guard;
mod router;
pub mod sse;
mod stream;
pub mod wire;
mod wire_usage;

use aster_forge_http::HttpClientBuildError;
use thiserror::Error;

pub use breaker::{CircuitBreaker, CircuitState};
pub use router::{ProviderDescriptor, ProviderKind, ProviderRouter, TokioCancelAdapter};
pub use stream::DEFAULT_STREAM_PHASE_TIMEOUT_MS;

/// Validates URL policy and HTTP URL parsing without DNS or client construction.
///
/// # Errors
/// Rejects invalid URLs without echoing query parameters.
pub fn validate_provider_urls(
    providers: &[solen_core::config::ProviderEndpointConfig],
) -> Result<(), solen_core::config::ConfigError> {
    for provider in providers {
        if provider.kind == solen_core::config::ProviderProtocol::Gemini {
            solen_core::config::gemini_endpoint_model(&provider.base_url)?;
        }
        wire::parse_base(&provider.base_url)?;
    }
    Ok(())
}

/// Errors raised while constructing [`ProviderRouter`].
#[derive(Debug, Error)]
pub enum ProviderBuildError {
    /// Invalid endpoint or model route.
    #[error(transparent)]
    Configuration(#[from] solen_core::config::ConfigError),
    /// Failed to build the shared `aster_forge_http::HttpClient` pool.
    #[error("failed to build provider HTTP client: {0}")]
    HttpClient(#[from] HttpClientBuildError),
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod stream_tests;

#[cfg(test)]
mod budget_isolation_tests;

#[cfg(test)]
mod budget_test_support;

#[cfg(test)]
mod budget_tests;

#[cfg(test)]
mod r7_tests;
#[cfg(test)]
mod s2_r2_tests;

#[cfg(test)]
mod s2_r3_tests;

#[cfg(test)]
mod s2_r3_boundary_tests;

#[cfg(test)]
mod s2_r4_tests;

#[cfg(test)]
mod wire_tests;

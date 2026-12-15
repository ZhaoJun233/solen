//! Layer 1 multi-provider LLM adapters, logical model routing, and circuit breakers.
//!
//! Isolated from `solen_engine` (Layer 2) so core Bot orchestration remains 100% network-free
//! and deterministic under unit tests. Concrete HTTP/SSE clients land in Phase 1.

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

use serde::{Deserialize, Serialize};
use solen_core::error::ErrorKind;
use solen_core::ports::ReadinessProbe;

/// Supported upstream LLM wire protocol families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    /// `OpenAI` Chat Completions / Responses compatible HTTP+SSE API.
    OpenAiCompatible,
    /// Anthropic Messages API.
    Anthropic,
    /// Google Gemini API.
    Gemini,
}

/// Three-state circuit breaker status for a single upstream provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    /// Requests flow normally.
    Closed,
    /// Upstream tripped after consecutive transient failures; fast-fail until cooldown expires.
    Open {
        /// Unix timestamp (seconds) after which a half-open probe is permitted.
        retry_after_unix: i64,
    },
    /// Allowing a single probe request to check upstream recovery.
    HalfOpen,
}

/// Deterministic per-provider circuit breaker driven by caller-supplied timestamps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CircuitBreaker {
    failure_threshold: u32,
    cooldown_secs: i64,
    consecutive_failures: u32,
    state: CircuitState,
}

impl CircuitBreaker {
    /// Constructs a new circuit breaker with a minimum threshold of 1 failure.
    #[must_use]
    pub const fn new(failure_threshold: u32, cooldown_secs: i64) -> Self {
        let clamped_threshold = if failure_threshold == 0 {
            1
        } else {
            failure_threshold
        };
        let clamped_cooldown = if cooldown_secs < 1 { 1 } else { cooldown_secs };
        Self {
            failure_threshold: clamped_threshold,
            cooldown_secs: clamped_cooldown,
            consecutive_failures: 0,
            state: CircuitState::Closed,
        }
    }

    /// Returns the current circuit state evaluated at `now_unix` (transitions `Open` -> `HalfOpen`).
    pub fn evaluate(&mut self, now_unix: i64) -> CircuitState {
        if let CircuitState::Open { retry_after_unix } = self.state
            && now_unix >= retry_after_unix
        {
            self.state = CircuitState::HalfOpen;
        }
        self.state
    }

    /// Returns `true` when the provider is allowed to accept a request at `now_unix`.
    pub fn allows_request(&mut self, now_unix: i64) -> bool {
        match self.evaluate(now_unix) {
            CircuitState::Closed | CircuitState::HalfOpen => true,
            CircuitState::Open { .. } => false,
        }
    }

    /// Records a successful upstream response, resetting the breaker to [`CircuitState::Closed`].
    pub const fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.state = CircuitState::Closed;
    }

    /// Records an error outcome; only [`ErrorKind::Transient`] increments the circuit trip counter.
    pub const fn record_error(&mut self, kind: ErrorKind, now_unix: i64) {
        if !kind.is_retryable() {
            return;
        }
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures >= self.failure_threshold {
            self.state = CircuitState::Open {
                retry_after_unix: now_unix.saturating_add(self.cooldown_secs),
            };
        }
    }
}

/// Static descriptor for a configured LLM provider route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderDescriptor {
    /// Stable provider identifier (for example `openai-primary`).
    pub id: String,
    /// Upstream protocol family.
    pub kind: ProviderKind,
    /// Default model identifier served by this provider.
    pub default_model: String,
    /// Lower priority value is tried first during failover.
    pub priority: u16,
    /// Whether this provider supports bounded multimodal image inputs.
    pub supports_vision: bool,
}

/// Registry of configured LLM providers (expanded with live HTTP/SSE clients in Phase 1).
#[derive(Debug, Clone, Default)]
pub struct ProviderRouter {
    providers: Vec<ProviderDescriptor>,
}

impl ProviderRouter {
    /// Creates an empty provider router (Fail-Closed until providers are configured).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            providers: Vec::new(),
        }
    }

    /// Registers a provider descriptor and keeps candidates ordered by ascending priority.
    pub fn register(&mut self, descriptor: ProviderDescriptor) {
        self.providers.push(descriptor);
        self.providers.sort_by_key(|item| item.priority);
    }

    /// Returns configured provider descriptors ordered by priority.
    #[must_use]
    pub fn providers(&self) -> &[ProviderDescriptor] {
        &self.providers
    }
}

impl ReadinessProbe for ProviderRouter {
    fn component_name(&self) -> &'static str {
        "providers"
    }

    fn is_ready(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::{CircuitBreaker, CircuitState, ProviderDescriptor, ProviderKind, ProviderRouter};
    use solen_core::error::ErrorKind;
    use solen_core::ports::ReadinessProbe;

    #[test]
    fn circuit_breaker_trips_only_on_transient_errors_and_recovers_after_cooldown() {
        let mut breaker = CircuitBreaker::new(2, 30);
        assert!(breaker.allows_request(1_000));

        // Permanent and policy errors must not trip the circuit breaker.
        breaker.record_error(ErrorKind::Permanent, 1_001);
        breaker.record_error(ErrorKind::PolicyDenied, 1_002);
        assert_eq!(breaker.evaluate(1_003), CircuitState::Closed);

        breaker.record_error(ErrorKind::Transient, 1_010);
        assert_eq!(breaker.evaluate(1_010), CircuitState::Closed);

        breaker.record_error(ErrorKind::Transient, 1_011);
        assert_eq!(
            breaker.evaluate(1_020),
            CircuitState::Open {
                retry_after_unix: 1_041
            }
        );
        assert!(!breaker.allows_request(1_040));
        assert!(breaker.allows_request(1_041));
        assert_eq!(breaker.evaluate(1_041), CircuitState::HalfOpen);

        breaker.record_success();
        assert_eq!(breaker.evaluate(1_042), CircuitState::Closed);
    }

    #[test]
    fn router_orders_providers_by_priority_and_reports_readiness() {
        let mut router = ProviderRouter::new();
        assert!(router.is_ready());
        router.register(ProviderDescriptor {
            id: "fallback".to_owned(),
            kind: ProviderKind::Anthropic,
            default_model: "claude-sonnet".to_owned(),
            priority: 20,
            supports_vision: true,
        });
        router.register(ProviderDescriptor {
            id: "primary".to_owned(),
            kind: ProviderKind::OpenAiCompatible,
            default_model: "gpt-4o-mini".to_owned(),
            priority: 10,
            supports_vision: true,
        });
        assert_eq!(router.providers().len(), 2);
        assert_eq!(
            router.providers().first().map(|p| p.id.as_str()),
            Some("primary")
        );
    }
}

//! Six-class typed error taxonomy for deterministic retry, circuit-breaking, and safe user output.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical six-way error classification used across all Solen layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    /// Retryable failure (network timeout, upstream 429/5xx, short circuit break).
    Transient,
    /// Non-retryable failure (invalid configuration, 401/403 credentials, malformed schema).
    Permanent,
    /// Fail-Closed security or authorization refusal (unauthorized scope, SSRF, tool denial).
    PolicyDenied,
    /// Explicit deadline expiry (connect, first-byte, read-idle, or turn budget timeout).
    ///
    /// Distinct from [`ErrorKind::Cancelled`] so timeouts can be logged, retried before any
    /// visible delta, and mapped to their own HTTP status and safe user message.
    Timeout,
    /// Explicit cancellation (shutdown signal, user abort, or caller disconnect).
    Cancelled,
    /// Unexpected internal invariant violation or storage fault.
    Internal,
}

impl ErrorKind {
    /// Returns the stable lowercase classification identifier for structured logs and metrics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Transient => "transient",
            Self::Permanent => "permanent",
            Self::PolicyDenied => "policy_denied",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
            Self::Internal => "internal",
        }
    }

    /// Returns `true` for retryable failures ([`ErrorKind::Transient`] and [`ErrorKind::Timeout`]),
    /// ensuring Fail-Fast on permanent, policy, cancelled, or internal errors.
    #[must_use]
    pub const fn is_retryable(self) -> bool {
        matches!(self, Self::Transient | Self::Timeout)
    }

    /// Returns a safe, generic user-facing message without leaking internals, secrets, or paths.
    #[must_use]
    pub const fn safe_user_message(self) -> &'static str {
        match self {
            Self::Transient => "The assistant is temporarily busy. Please try again shortly.",
            Self::Permanent => "This request cannot be completed with the current configuration.",
            Self::PolicyDenied => "Action denied by access policy.",
            Self::Timeout => "The assistant took too long to respond. Please try again shortly.",
            Self::Cancelled => "The request was cancelled.",
            Self::Internal => "An internal error occurred while processing the request.",
        }
    }
}

/// Unified typed domain error carrying explicit [`ErrorKind`] classification.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SolenError {
    /// Retryable upstream or transport error.
    #[error("transient failure in {component}: {detail}")]
    Transient {
        /// Subsystem name.
        component: &'static str,
        /// Safe diagnostic detail (never containing secrets or raw user messages).
        detail: String,
    },
    /// Non-retryable configuration, validation, or upstream client error.
    #[error("permanent failure in {component}: {detail}")]
    Permanent {
        /// Subsystem name.
        component: &'static str,
        /// Safe diagnostic detail.
        detail: String,
    },
    /// Fail-Closed policy or authorization refusal.
    #[error("policy denied in {component}: {reason}")]
    PolicyDenied {
        /// Subsystem name.
        component: &'static str,
        /// Machine-readable refusal reason.
        reason: &'static str,
    },
    /// Operation deadline expired (distinct from caller or shutdown cancellation).
    #[error("operation timed out in {component}")]
    Timeout {
        /// Subsystem name.
        component: &'static str,
    },
    /// Operation cancelled by caller abort or runtime shutdown.
    #[error("operation cancelled in {component}")]
    Cancelled {
        /// Subsystem name.
        component: &'static str,
    },
    /// Internal runtime or storage fault.
    #[error("internal failure in {component}: {detail}")]
    Internal {
        /// Subsystem name.
        component: &'static str,
        /// Safe diagnostic detail.
        detail: String,
    },
}

impl SolenError {
    /// Returns the structured [`ErrorKind`] for routing, metrics, and retry decisions.
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        match self {
            Self::Transient { .. } => ErrorKind::Transient,
            Self::Permanent { .. } => ErrorKind::Permanent,
            Self::PolicyDenied { .. } => ErrorKind::PolicyDenied,
            Self::Timeout { .. } => ErrorKind::Timeout,
            Self::Cancelled { .. } => ErrorKind::Cancelled,
            Self::Internal { .. } => ErrorKind::Internal,
        }
    }

    /// Returns `true` if the operation may be retried or failed over to a backup provider.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        self.kind().is_retryable()
    }

    /// Returns a safe user-facing explanation stripped of internal details.
    #[must_use]
    pub const fn safe_user_message(&self) -> &'static str {
        self.kind().safe_user_message()
    }
}

#[cfg(test)]
mod tests {
    use super::{ErrorKind, SolenError};

    #[test]
    fn classifies_all_six_error_kinds_and_retryability() {
        let transient = SolenError::Transient {
            component: "providers",
            detail: "upstream_503".to_owned(),
        };
        assert_eq!(transient.kind(), ErrorKind::Transient);
        assert!(transient.is_retryable());

        let permanent = SolenError::Permanent {
            component: "providers",
            detail: "invalid_api_key".to_owned(),
        };
        assert_eq!(permanent.kind(), ErrorKind::Permanent);
        assert!(!permanent.is_retryable());

        let denied = SolenError::PolicyDenied {
            component: "policy",
            reason: "mutating_tool_forbidden",
        };
        assert_eq!(denied.kind(), ErrorKind::PolicyDenied);
        assert!(!denied.is_retryable());
        assert!(
            !denied
                .safe_user_message()
                .contains("mutating_tool_forbidden")
        );

        let timeout = SolenError::Timeout {
            component: "providers",
        };
        assert_eq!(timeout.kind(), ErrorKind::Timeout);
        assert_eq!(ErrorKind::Timeout.as_str(), "timeout");
        assert!(timeout.is_retryable());
        assert!(
            timeout
                .safe_user_message()
                .to_ascii_lowercase()
                .contains("too long")
        );

        let cancelled = SolenError::Cancelled {
            component: "engine",
        };
        assert_eq!(ErrorKind::Cancelled.as_str(), "cancelled");
        assert!(!cancelled.safe_user_message().contains("timed out"));
        assert_eq!(cancelled.kind(), ErrorKind::Cancelled);
        assert!(!cancelled.is_retryable());

        let internal = SolenError::Internal {
            component: "storage",
            detail: "checksum_mismatch".to_owned(),
        };
        assert_eq!(internal.kind(), ErrorKind::Internal);
        assert!(!internal.is_retryable());
        assert!(!internal.safe_user_message().contains("checksum_mismatch"));
    }
}

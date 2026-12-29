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

/// Payload-free reasons safe to expose across the local protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChatFailure {
    /// Upstream output budget exhausted.
    MaxTokens,
    /// Upstream moderation stopped generation.
    ContentFilter,
    /// No usable final answer or finish marker.
    Incomplete,
    /// Unrecognized provider finish marker.
    UnknownFinish,
    /// Stream lost before transport termination.
    TransportInterrupted,
    /// One or more calls failed structural validation.
    InvalidToolArguments,
    /// Encoded local response exceeds the frame limit.
    ResponseTooLarge,
    /// Tool rounds exhausted without a usable final answer.
    ToolRoundsExhausted,
    /// Upstream SSE contained invalid UTF-8 before payload validation.
    InvalidStreamEncoding,
}

impl ChatFailure {
    const ALL: [Self; 9] = [
        Self::MaxTokens,
        Self::ContentFilter,
        Self::Incomplete,
        Self::UnknownFinish,
        Self::TransportInterrupted,
        Self::InvalidToolArguments,
        Self::ResponseTooLarge,
        Self::ToolRoundsExhausted,
        Self::InvalidStreamEncoding,
    ];

    /// Stable protocol code, never a provider string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MaxTokens => "max_tokens",
            Self::ContentFilter => "content_filter",
            Self::Incomplete => "incomplete_generation",
            Self::UnknownFinish => "unknown_finish_reason",
            Self::TransportInterrupted => "transport_interrupted",
            Self::InvalidToolArguments => "invalid_tool_arguments",
            Self::ResponseTooLarge => "response_too_large",
            Self::ToolRoundsExhausted => "tool_rounds_exhausted",
            Self::InvalidStreamEncoding => "invalid_stream_encoding",
        }
    }

    /// Failure-specific advice, or `None` to retain the generic [`SolenError`] message.
    #[must_use]
    pub const fn safe_user_message(self) -> Option<&'static str> {
        match self {
            Self::ToolRoundsExhausted => {
                Some("The assistant reached the maximum tool rounds without a final answer.")
            }
            Self::InvalidStreamEncoding => {
                Some("The upstream response could not be decoded safely. Please try again shortly.")
            }
            Self::MaxTokens
            | Self::ContentFilter
            | Self::Incomplete
            | Self::UnknownFinish
            | Self::TransportInterrupted
            | Self::InvalidToolArguments
            | Self::ResponseTooLarge => None,
        }
    }

    /// Accept only known protocol codes from a daemon.
    #[must_use]
    pub fn from_code(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|reason| reason.as_str() == code)
    }
}

/// Unified typed domain error carrying explicit [`ErrorKind`] classification.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SolenError {
    /// Chat failure independent of fallback delivery.
    #[error("chat failed: {}", .0.as_str())]
    Chat(ChatFailure),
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

/// Non-retryable input failures that chat clients can act on without inspecting diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChatRejection {
    /// An explicit model selection has no configured route.
    UnknownModelAlias,
    /// Required context exceeds the configured input limit.
    ContextBudgetExceeded,
}

impl ChatRejection {
    /// Stable code for control and local chat clients.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownModelAlias => "unknown_model_alias",
            Self::ContextBudgetExceeded => "context_budget_exceeded",
        }
    }

    /// Safe guidance without the rejected alias or message.
    #[must_use]
    pub const fn safe_user_message(self) -> &'static str {
        match self {
            Self::UnknownModelAlias => "Choose a configured model alias or clear the override.",
            Self::ContextBudgetExceeded => {
                "The required context exceeds the input budget. Shorten the request or raise the limit."
            }
        }
    }
}

impl From<ChatRejection> for SolenError {
    fn from(reason: ChatRejection) -> Self {
        Self::Permanent {
            component: "chat_request",
            detail: reason.as_str().to_owned(),
        }
    }
}

impl SolenError {
    /// Original typed cause, not the delivery status of any fallback.
    #[must_use]
    pub const fn chat_failure(&self) -> Option<ChatFailure> {
        if let Self::Chat(reason) = self {
            Some(*reason)
        } else {
            None
        }
    }
    /// Only expose known request codes, never arbitrary provider or storage details.
    #[must_use]
    pub fn chat_rejection(&self) -> Option<ChatRejection> {
        let Self::Permanent {
            component: "chat_request",
            detail,
        } = self
        else {
            return None;
        };
        [
            ChatRejection::UnknownModelAlias,
            ChatRejection::ContextBudgetExceeded,
        ]
        .into_iter()
        .find(|reason| reason.as_str() == detail)
    }

    /// Returns the structured [`ErrorKind`] for routing, metrics, and retry decisions.
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        match self {
            Self::Chat(ChatFailure::TransportInterrupted) | Self::Transient { .. } => {
                ErrorKind::Transient
            }
            Self::Chat(_) | Self::Permanent { .. } => ErrorKind::Permanent,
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
    use super::{ChatFailure, ChatRejection, ErrorKind, SolenError};

    #[test]
    fn chat_failure_codes_round_trip_and_only_transport_is_retryable() {
        for reason in ChatFailure::ALL {
            assert_eq!(ChatFailure::from_code(reason.as_str()), Some(reason));
            let kind = if reason == ChatFailure::TransportInterrupted {
                ErrorKind::Transient
            } else {
                ErrorKind::Permanent
            };
            assert_eq!(SolenError::Chat(reason).kind(), kind);
            assert_eq!(
                reason.safe_user_message().is_some(),
                matches!(
                    reason,
                    ChatFailure::ToolRoundsExhausted | ChatFailure::InvalidStreamEncoding
                )
            );
        }
        assert_eq!(ChatFailure::from_code("unknown"), None);
        assert_eq!(
            ChatFailure::from_code("tool_rounds_exhausted"),
            Some(ChatFailure::ToolRoundsExhausted)
        );
        assert_eq!(
            ChatFailure::from_code("invalid_stream_encoding"),
            Some(ChatFailure::InvalidStreamEncoding)
        );
    }

    #[test]
    fn chat_rejections_are_permanent_and_allowlisted() {
        for (reason, code) in [
            (ChatRejection::UnknownModelAlias, "unknown_model_alias"),
            (
                ChatRejection::ContextBudgetExceeded,
                "context_budget_exceeded",
            ),
        ] {
            let error = SolenError::from(reason);
            assert_eq!(error.kind(), ErrorKind::Permanent);
            assert!(!error.is_retryable());
            assert_eq!(error.chat_rejection(), Some(reason));
            assert_eq!(reason.as_str(), code);
            assert!(!reason.safe_user_message().is_empty());
        }
        for (component, detail) in [
            ("provider", "unknown_model_alias"),
            ("chat_request", "other"),
        ] {
            let error = SolenError::Permanent {
                component,
                detail: detail.into(),
            };
            assert_eq!(error.chat_rejection(), None);
        }
    }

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

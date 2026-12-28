use axum::{
    Json,
    http::{HeaderValue, StatusCode as Status, header},
    response::{IntoResponse, Response},
};
use serde_json::json;
use solen_core::{
    error::{ErrorKind as Kind, SolenError},
    ports::ControlPortError as Port,
};

pub(crate) struct ApiError(Status, &'static str, Kind, Option<u64>);

impl ApiError {
    pub(crate) const fn new(status: Status, code: &'static str, kind: Kind) -> Self {
        Self(status, code, kind, None)
    }
    pub(crate) const fn invalid() -> Self {
        Self::permanent(Status::BAD_REQUEST, "invalid_request")
    }
    pub(crate) const fn permanent(status: Status, code: &'static str) -> Self {
        Self::new(status, code, Kind::Permanent)
    }
}

impl From<Port> for ApiError {
    fn from(value: Port) -> Self {
        match value {
            Port::InvalidRequest { code, .. } => Self::permanent(Status::BAD_REQUEST, code),
            Port::Forbidden { code, .. } => Self::new(Status::FORBIDDEN, code, Kind::PolicyDenied),
            Port::NotFound { code } => Self::permanent(Status::NOT_FOUND, code),
            Port::Conflict { code, .. } => Self::permanent(Status::CONFLICT, code),
            Port::RateLimited {
                code,
                retry_after_secs,
            } => Self(
                Status::TOO_MANY_REQUESTS,
                code,
                Kind::Transient,
                Some(retry_after_secs),
            ),
            Port::FeatureDisabled { .. } => {
                Self::permanent(Status::NOT_IMPLEMENTED, "feature_disabled")
            }
            Port::Domain(err) => match err {
                SolenError::PolicyDenied { reason, .. } => {
                    Self::new(Status::FORBIDDEN, reason, Kind::PolicyDenied)
                }
                SolenError::Chat(reason) => {
                    Self::new(Status::BAD_GATEWAY, reason.as_str(), err.kind())
                }
                SolenError::Transient { .. } => Self::new(
                    Status::SERVICE_UNAVAILABLE,
                    "temporarily_unavailable",
                    Kind::Transient,
                ),
                SolenError::Timeout { .. } => {
                    Self::new(Status::GATEWAY_TIMEOUT, "timeout", Kind::Timeout)
                }
                SolenError::Cancelled { .. } => Self::new(
                    Status::SERVICE_UNAVAILABLE,
                    "service_shutting_down",
                    Kind::Cancelled,
                ),
                SolenError::Permanent { .. } => Self::invalid(),
                SolenError::Internal { .. } => Self::new(
                    Status::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    Kind::Internal,
                ),
            },
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let Self(status, code, kind, retry) = self;
        // Never propagate extractor messages, SQL, paths or operator-supplied details.
        let message = match code {
            "conversation_not_found" => "Conversation not found.",
            "unauthorized" => "A valid bearer credential is required.",
            "control_auth_unconfigured" => "Control authentication unavailable.",
            "unknown_model_alias" => {
                solen_core::error::ChatRejection::UnknownModelAlias.safe_user_message()
            }
            "invalid_request" => "Invalid request.",
            "invalid_cursor" => "Supply both cursor fields from the previous page.",
            "payload_too_large" => "Request body exceeds the allowed size.",
            "unsupported_media_type" => "Expected application/json.",
            "feature_disabled" => "This feature is disabled.",
            _ => kind.safe_user_message(),
        };
        let mut response = (
            status,
            Json(json!({"error":{"kind":kind,"code":code,"message":message}})),
        )
            .into_response();
        if status == Status::UNAUTHORIZED {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer realm=\"solen-control\""),
            );
        }
        if let Some(delay) = retry {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(delay));
        }
        secure_json(&mut response);
        response
    }
}

pub(crate) fn secure_json(response: &mut Response) {
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
}

#[cfg(test)]
mod tests {
    use super::{ApiError, IntoResponse, Port, SolenError};
    use serde_json::{Value, json};
    const PRIVATE: &str = "synthetic-private-detail";

    async fn check(error: Port, status: u16, code: &str, kind: &str) {
        let response = ApiError::from(error).into_response();
        assert_eq!(response.status(), status);
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .expect("bytes");
        let result: Value = serde_json::from_slice(&bytes).expect("JSON");
        assert!(!result.to_string().contains(PRIVATE));
        assert_eq!(result.pointer("/error/code"), Some(&json!(code)));
        assert_eq!(result.pointer("/error/kind"), Some(&json!(kind)));
    }
    #[tokio::test]
    async fn every_admin_error_has_a_safe_stable_wire_mapping() {
        for (error, status, code, kind) in [
            (
                Port::InvalidRequest {
                    code: "bad",
                    message: PRIVATE.into(),
                },
                400,
                "bad",
                "permanent",
            ),
            (
                Port::Forbidden {
                    code: "denied",
                    message: PRIVATE.into(),
                },
                403,
                "denied",
                "policy_denied",
            ),
            (
                Port::NotFound { code: "missing" },
                404,
                "missing",
                "permanent",
            ),
            (
                Port::Conflict {
                    code: "busy",
                    message: PRIVATE.into(),
                },
                409,
                "busy",
                "permanent",
            ),
            (
                Port::RateLimited {
                    code: "slow",
                    retry_after_secs: 2,
                },
                429,
                "slow",
                "transient",
            ),
            (
                Port::FeatureDisabled {
                    code: "feature_disabled",
                },
                501,
                "feature_disabled",
                "permanent",
            ),
        ] {
            check(error, status, code, kind).await;
        }
    }
    #[tokio::test]
    async fn every_domain_error_has_a_safe_stable_wire_mapping() {
        let component = "control";
        for (error, status, code, kind) in [
            (
                SolenError::Internal {
                    component,
                    detail: PRIVATE.into(),
                },
                500,
                "internal_error",
                "internal",
            ),
            (SolenError::Timeout { component }, 504, "timeout", "timeout"),
            (
                SolenError::Cancelled { component },
                503,
                "service_shutting_down",
                "cancelled",
            ),
            (
                SolenError::PolicyDenied {
                    component,
                    reason: "policy",
                },
                403,
                "policy",
                "policy_denied",
            ),
            (
                SolenError::Permanent {
                    component,
                    detail: PRIVATE.into(),
                },
                400,
                "invalid_request",
                "permanent",
            ),
            (
                SolenError::Transient {
                    component,
                    detail: PRIVATE.into(),
                },
                503,
                "temporarily_unavailable",
                "transient",
            ),
        ] {
            check(error.into(), status, code, kind).await;
        }
    }
}

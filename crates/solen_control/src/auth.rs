use crate::{ControlPlaneState, error::ApiError};
use axum::{
    extract::{Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::Next,
    response::Response,
};
use sha2::{Digest, Sha256};
use solen_core::{config::MAX_CONTROL_TOKEN_BYTES, error::ErrorKind};
use subtle::ConstantTimeEq;

const MAX_AUTH_HEADER_BYTES: usize = 4096;
fn bearer(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let raw = values.next()?;
    if values.next().is_some() || raw.as_bytes().len() > MAX_AUTH_HEADER_BYTES {
        return None;
    }
    let (scheme, token) = raw
        .to_str()
        .ok()?
        .trim_matches([' ', '\t'])
        .split_once(' ')?;
    (scheme.eq_ignore_ascii_case("bearer")
        && (1..=MAX_CONTROL_TOKEN_BYTES).contains(&token.len())
        && token.bytes().all(|b| b.is_ascii_graphic()))
    .then_some(token)
}
pub(crate) async fn require_control_bearer(
    State(state): State<ControlPlaneState>,
    request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    authorize(&state, request.headers())?;
    Ok(next.run(request).await)
}

pub(crate) fn authorize(state: &ControlPlaneState, headers: &HeaderMap) -> Result<(), ApiError> {
    let expected = state
        .auth
        .as_ref()
        .and_then(|port| port.expected_token_sha256())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "control_auth_unconfigured",
                ErrorKind::PolicyDenied,
            )
        })?;
    let unauthorized = || {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            ErrorKind::PolicyDenied,
        )
    };
    let token = bearer(headers).ok_or_else(unauthorized)?;
    let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    if !bool::from(expected.ct_eq(&digest)) {
        return Err(unauthorized());
    }
    Ok(())
}

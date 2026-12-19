use crate::{
    ControlPlaneState,
    auth::require_control_bearer,
    error::{ApiError, secure_json},
    input,
    openapi::{self, Operation, Route},
};
use axum::{
    Json, Router,
    body::to_bytes,
    extract::{DefaultBodyLimit, FromRequestParts, Path, Request, State},
    http::{StatusCode as Status, request::Parts},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{MethodFilter, on},
};
use serde_json::json;
use solen_core::{
    channel::ConversationKey,
    error::ErrorKind,
    ports::{ControlAdminPort, ControlPortError, ConversationPatch, SecretValue},
};
use std::sync::atomic::Ordering;

pub(crate) fn router(state: &ControlPlaneState) -> Router<ControlPlaneState> {
    let mut v1 = Router::new();
    for route in openapi::ROUTE_MANIFEST.iter().filter(|r| !r.public()) {
        if let Ok(method) = MethodFilter::try_from(route.method.clone()) {
            v1 = v1.route(
                route.path,
                on(method, move |State(s), request| handle(s, route, request)),
            );
        }
    }
    v1.method_not_allowed_fallback(|| async {
        ApiError::permanent(Status::METHOD_NOT_ALLOWED, "method_not_allowed")
    })
    .layer(DefaultBodyLimit::max(state.max_api_body_bytes))
    .layer(middleware::from_fn_with_state(
        state.clone(),
        require_control_bearer,
    ))
    .layer(middleware::from_fn(json_response))
}
pub(crate) async fn missing(
    State(state): State<ControlPlaneState>,
    request: Request,
) -> Result<Response, ApiError> {
    let path = request.uri().path();
    if path == "/api/v1" || path.starts_with("/api/v1/") {
        crate::auth::authorize(&state, request.headers())?;
        return Err(ApiError::permanent(Status::NOT_FOUND, "route_not_found"));
    }
    Ok(Status::NOT_FOUND.into_response())
}
async fn json_response(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    secure_json(&mut response);
    response
}
async fn handle(
    state: ControlPlaneState,
    route: &'static Route,
    request: Request,
) -> Result<Response, ApiError> {
    let (mut parts, body) = request.into_parts();
    let bytes = to_bytes(body, route.body_limit.min(state.max_api_body_bytes))
        .await
        .map_err(|_err| ApiError::permanent(Status::PAYLOAD_TOO_LARGE, "payload_too_large"))?;
    if route.operation == Operation::Document {
        return Ok(Json(openapi::document(state.version)).into_response());
    }
    let admin = state.admin.as_deref().ok_or_else(|| {
        ApiError::new(
            Status::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            ErrorKind::Transient,
        )
    })?;
    if matches!(route.operation, Operation::Clear | Operation::Reload) && !bytes.is_empty() {
        input::json::<input::Empty>(&parts.headers, &bytes)?;
    }
    match route.operation {
        Operation::Status => status_response(&state, admin).await,
        Operation::Conversations => {
            Ok(Json(admin.conversations(input::page(&parts.uri)?).await?).into_response())
        }
        Operation::Conversation | Operation::Patch | Operation::Clear => {
            conversation(admin, route.operation, &mut parts, &bytes).await
        }
        Operation::Facts => facts(admin, input::query(&parts.uri)?).await,
        Operation::Rules => {
            let q: input::Rules = input::query(&parts.uri)?;
            if let Some(scope) = &q.scope_key {
                input::validate_rule_key(scope, "*")?;
            }
            Ok(Json(json!({"items":admin.rules(q.scope_key).await?})).into_response())
        }
        Operation::PutRule => {
            let rule =
                input::json::<input::Rule>(&parts.headers, &bytes)?.validated(state.now_unix())?;
            admin.put_rule(rule).await?;
            Ok(Json(json!({"stored":true})).into_response())
        }
        Operation::DeleteRule => {
            let q: input::DeleteRule = input::query(&parts.uri)?;
            input::validate_rule_key(&q.scope_key, &q.principal_id)?;
            admin.delete_rule(q.scope_key, q.principal_id).await?;
            Ok(Json(json!({"deleted":true})).into_response())
        }
        Operation::Secrets => {
            Ok(Json(json!({"names":admin.secret_names().await?})).into_response())
        }
        Operation::PutSecret | Operation::DeleteSecret => {
            let name = path(&mut parts).await?;
            if route.operation == Operation::DeleteSecret {
                admin.delete_secret(name.clone()).await?;
                return Ok(Json(json!({"name":name,"deleted":true})).into_response());
            }
            let input: input::Secret = input::json(&parts.headers, &bytes)?;
            let now = state.now_unix();
            let restart = admin
                .put_secret(name.clone(), SecretValue::new(input.value), now)
                .await?;
            Ok(Json(
                json!({"name":name,"stored":true,"updated_unix":now,"restart_required":restart}),
            )
            .into_response())
        }
        Operation::Reload => Ok(Json(admin.reload_mcp().await?).into_response()),
        Operation::Reminders | Operation::Cancel => {
            if !admin.reminders_enabled() {
                return Err(ControlPortError::FeatureDisabled {
                    code: "feature_disabled",
                }
                .into());
            }
            if route.operation == Operation::Cancel {
                let q: input::Cancel = input::query(&parts.uri)?;
                check_reminder_scope(&q.conversation_key)?;
                if !(1..=128).contains(&q.id.chars().count()) {
                    return Err(ApiError::invalid());
                }
                admin
                    .cancel_reminder(q.conversation_key, q.id.clone(), state.now_unix())
                    .await?;
                return Ok(Json(json!({"id":q.id,"cancelled":true})).into_response());
            }
            let q: input::Reminders = input::query(&parts.uri)?;
            check_reminder_scope(&q.conversation_key)?;
            let items = admin.reminders(q.conversation_key.clone()).await?;
            let scope = solen_core::redaction::redact_text_shape(q.conversation_key.as_str());
            Ok(Json(json!({"conversation_key_masked":scope,"items":items})).into_response())
        }
        Operation::Health | Operation::Ready | Operation::Document => Err(ApiError::invalid()),
    }
}
async fn facts(admin: &dyn ControlAdminPort, f: input::Facts) -> Result<Response, ApiError> {
    if f.scope_key.is_official() {
        return Err(ApiError::new(
            Status::FORBIDDEN,
            "official_memory_read_forbidden",
            ErrorKind::PolicyDenied,
        ));
    }
    if f.q.len() > 256 || f.scope_key.as_str() == "*" {
        return Err(ApiError::invalid());
    }
    let items = admin
        .facts(f.scope_key, f.q, input::limit(f.limit.unwrap_or(20))?)
        .await?;
    Ok(Json(json!({"items":items})).into_response())
}

fn check_reminder_scope(key: &ConversationKey) -> Result<(), ApiError> {
    if key.is_official() {
        return Err(ApiError::new(
            Status::FORBIDDEN,
            "official_reminder_forbidden",
            ErrorKind::PolicyDenied,
        ));
    }
    Ok(())
}
async fn status_response(
    state: &ControlPlaneState,
    admin: &dyn ControlAdminPort,
) -> Result<Response, ApiError> {
    let status = admin.status().await?;
    let components = state.component_readiness();
    let ready = state.ready.load(Ordering::Acquire) && components.values().all(|ok| *ok);
    Ok(Json(json!({
        "service":solen_core::DAEMON_NAME,"version":state.version,
        "timestamp_unix":state.now_unix(),"ready":ready,"components":components,
        "runtime":status.runtime,"providers":status.providers,"channels":status.channels
    }))
    .into_response())
}
async fn path(parts: &mut Parts) -> Result<String, ApiError> {
    Path::<String>::from_request_parts(parts, &())
        .await
        .map(|p| p.0)
        .map_err(|_err| ApiError::invalid())
}
async fn conversation(
    admin: &dyn ControlAdminPort,
    op: Operation,
    parts: &mut Parts,
    bytes: &[u8],
) -> Result<Response, ApiError> {
    let key = ConversationKey::parse(path(parts).await?).map_err(|_err| ApiError::invalid())?;
    if op == Operation::Clear {
        admin.clear_context(key.clone()).await?;
        return Ok(Json(json!({"conversation_key":key,"cleared":true})).into_response());
    }
    if op == Operation::Patch {
        let patch: ConversationPatch = input::json(&parts.headers, bytes)?;
        patch.validate(&key).map_err(ControlPortError::Domain)?;
        return Ok(Json(admin.patch(key, patch).await?).into_response());
    }
    Ok(Json(admin.conversation(key).await?).into_response())
}

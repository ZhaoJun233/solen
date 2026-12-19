//! Authentication and route contract at the actual Axum service boundary.
use aster_forge_metrics::MetricsProvider;
use aster_forge_utils::time::SystemClock;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderValue, Request, StatusCode, header},
    response::Response,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use solen_control::{ControlPlaneState, ROUTE_MANIFEST, build_router};
use solen_core::ports::{ControlAuthPort, MetricsAuthMode};
use std::{collections::BTreeSet, sync::Arc};
use tower::ServiceExt;

const TOKEN: &str = "synthetic-control-10001";
struct Credential(Option<[u8; 32]>);
impl ControlAuthPort for Credential {
    fn expected_token_sha256(&self) -> Option<[u8; 32]> {
        self.0
    }
}
fn router(token: Option<&str>, mode: MetricsAuthMode) -> Router {
    let credential = Credential(token.map(|v| Sha256::digest(v).into()));
    let state = ControlPlaneState::new("test", Arc::new(SystemClock)).with_control_auth(
        Arc::new(credential),
        mode,
        65536,
    );
    let metrics = MetricsProvider::builder()
        .with_prometheus()
        .expect("metrics")
        .build()
        .expect("build");
    build_router(state, metrics)
}
async fn get(router: &Router, path: &str, headers: &[&[u8]]) -> Response {
    let mut request = Request::builder()
        .uri(path)
        .body(Body::empty())
        .expect("request");
    for raw in headers {
        request.headers_mut().append(
            header::AUTHORIZATION,
            HeaderValue::from_bytes(raw).expect("header"),
        );
    }
    router.clone().oneshot(request).await.expect("response")
}
async fn body(response: Response) -> Value {
    let headers = response.headers();
    for (k, v) in [
        (header::CACHE_CONTROL, "no-store"),
        (header::CONTENT_TYPE, "application/json; charset=utf-8"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    ] {
        assert_eq!(headers.get(k).expect("header"), v);
    }
    serde_json::from_slice(
        &to_bytes(response.into_body(), 1_048_576)
            .await
            .expect("bytes"),
    )
    .expect("JSON")
}
#[tokio::test]
async fn rejects_ambiguous_headers_query_credentials_and_unconfigured_metrics() {
    let protected = router(Some(TOKEN), MetricsAuthMode::RequireBearer);
    let valid = format!("Bearer {TOKEN}");
    let missing = get(&protected, "/api/v1/unknown", &[valid.as_bytes()]).await;
    assert_eq!(missing.status(), 404);
    assert_eq!(
        body(missing).await.pointer("/error/code"),
        Some(&json!("route_not_found"))
    );
    assert_eq!(get(&protected, "/api/v1/unknown", &[]).await.status(), 401);
    let boundary = format!(
        "{}{valid}",
        " ".repeat(4096_usize.saturating_sub(valid.len()))
    );
    assert_eq!(
        get(&protected, "/api/v1/openapi.json", &[boundary.as_bytes()])
            .await
            .status(),
        200
    );
    let long = "x".repeat(1024);
    let longest = router(Some(&long), MetricsAuthMode::Public);
    assert_eq!(
        get(
            &longest,
            "/api/v1/openapi.json",
            &[format!("Bearer {long}").as_bytes()]
        )
        .await
        .status(),
        200
    );
    for raw in [
        vec![],
        vec![valid.as_bytes(), valid.as_bytes()],
        vec![b"Bearer \xff"],
        vec![b"Bearer wrong"],
        vec![b"Bearer"],
        vec![b"Bearer\tsynthetic-control-10001"],
        vec![b"Bearer  synthetic-control-10001"],
        vec![b"Basic synthetic-control-10001"],
        vec![format!("Bearer {}", "a".repeat(1025)).as_bytes()],
        vec![format!("{}{valid}", " ".repeat(4096)).as_bytes()],
    ] {
        let response = get(
            &protected,
            &format!("/api/v1/openapi.json?token={TOKEN}&access_token={TOKEN}"),
            &raw,
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response
                .headers()
                .get(header::WWW_AUTHENTICATE)
                .expect("challenge"),
            "Bearer realm=\"solen-control\""
        );
        assert_eq!(
            body(response).await.pointer("/error/code"),
            Some(&json!("unauthorized"))
        );
    }
    assert_eq!(get(&protected, "/metrics", &[]).await.status(), 401);
    assert_eq!(
        get(&protected, "/metrics", &[valid.as_bytes()])
            .await
            .status(),
        200
    );
    let missing = router(None, MetricsAuthMode::RequireBearer);
    for path in ["/metrics", "/api/v1/status", "/api/v1/openapi.json"] {
        let response = get(&missing, path, &[valid.as_bytes()]).await;
        assert_eq!(response.status(), 503);
        assert_eq!(
            body(response).await.pointer("/error/code"),
            Some(&json!("control_auth_unconfigured"))
        );
    }
    assert_eq!(get(&missing, "/healthz", &[]).await.status(), 200);
    assert_eq!(get(&missing, "/readyz", &[]).await.status(), 200);
}
#[tokio::test]
async fn manifest_matches_all_mounted_operations_and_explicit_security() {
    let router = router(Some(TOKEN), MetricsAuthMode::Public);
    let response = get(
        &router,
        "/api/v1/openapi.json",
        &[b" \tbEaReR synthetic-control-10001\t "],
    )
    .await;
    assert_eq!(response.status(), 200);
    let doc = body(response).await;
    assert_eq!(
        doc.pointer(
            "/paths/~1api~1v1~1reminders/get/responses/200/content/application~1json/schema/required"
        )
        .and_then(Value::as_array)
        .map(Vec::len),
        Some(2)
    );
    assert_eq!(doc.get("openapi"), Some(&json!("3.1.0")));
    assert!(doc.get("security").is_none());
    let paths = doc.get("paths").and_then(Value::as_object).expect("paths");
    assert_eq!(paths.len(), 13);
    let mut documented = BTreeSet::new();
    for (path, operations) in paths {
        for (method, spec) in operations.as_object().expect("operations") {
            let expected = if matches!(path.as_str(), "/healthz" | "/readyz") {
                json!([])
            } else {
                assert!(path.starts_with("/api/v1/"));
                json!([{"bearerAuth":[]}])
            };
            assert_eq!(spec.get("security"), Some(&expected));
            documented.insert((path.as_str(), method.clone()));
        }
    }
    assert_eq!(documented.len(), 18);
    assert_eq!(ROUTE_MANIFEST.len(), 18);
    let reminder_item = doc
        .pointer(
            "/paths/~1api~1v1~1reminders/get/responses/200/content/application~1json/schema/properties/items/items",
        )
        .expect("reminder item schema");
    let reminder_fields = reminder_item
        .get("properties")
        .and_then(Value::as_object)
        .expect("reminder properties");
    assert_eq!(reminder_fields.len(), 9);
    assert!(reminder_fields.get("payload_text").is_none());
    assert!(reminder_fields.get("created_by").is_none());
    for route in ROUTE_MANIFEST {
        assert!(documented.remove(&(route.path, route.method.as_str().to_ascii_lowercase())));
        let path = route
            .path
            .replace("{key}", "local:test")
            .replace("{name}", "test");
        let request = Request::builder()
            .uri(path)
            .method(route.method.clone())
            .body(Body::empty())
            .expect("request");
        let response = router.clone().oneshot(request).await.expect("response");
        assert_eq!(
            response.status(),
            if route.path.starts_with("/api/") {
                401
            } else {
                200
            }
        );
    }
    assert!(documented.is_empty());
    assert_eq!(get(&router, "/metrics", &[]).await.status(), 200);
    let guard = get(&router, "/web/assets/missing.js", &[]).await;
    assert_eq!(guard.status(), 404);
    assert_eq!(
        guard.headers().get(header::CACHE_CONTROL).expect("cache"),
        "no-store"
    );
}

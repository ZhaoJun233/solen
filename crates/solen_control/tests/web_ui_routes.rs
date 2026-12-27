//! Deterministic `/ui/`, `/web/assets/*`, mount-conflict and `/api/v1` regression tests.
#[cfg(feature = "web-ui")]
mod gzip_decode {
    include!("build_support/gzip_decode.rs");
}

use aster_forge_metrics::MetricsProvider;
use aster_forge_utils::time::SystemClock;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Method, Request, StatusCode, header},
    response::Response,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use solen_control::{ControlPlaneState, build_router};
use solen_core::{
    channel::ChannelKind,
    error::SolenError,
    ports::{
        BoxFuture, ControlAuthPort, MetricsAuthMode, WebhookHeaderSpec, WebhookHttpStatus,
        WebhookIngressPort, WebhookRequest, WebhookResponse,
    },
};
use std::sync::Arc;
use tower::ServiceExt;

const TOKEN: &str = "synthetic-control-20001";
#[cfg(feature = "web-ui")]
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";

struct Credential(Option<[u8; 32]>);
impl ControlAuthPort for Credential {
    fn expected_token_sha256(&self) -> Option<[u8; 32]> {
        self.0
    }
}

struct StubWebhook {
    path: &'static str,
}
impl WebhookIngressPort for StubWebhook {
    fn channel_kind(&self) -> ChannelKind {
        ChannelKind::Feishu
    }
    fn mount_path(&self) -> &'static str {
        self.path
    }
    fn max_body_bytes(&self) -> usize {
        1024
    }
    fn request_deadline_ms(&self) -> u64 {
        1000
    }
    fn header_spec(&self) -> WebhookHeaderSpec {
        WebhookHeaderSpec {
            signature: "x-sign",
            timestamp: "x-time",
            nonce: None,
            auxiliary: None,
        }
    }
    fn handle_webhook<'a>(
        &'a self,
        _req: WebhookRequest<'a>,
    ) -> BoxFuture<'a, Result<WebhookResponse, SolenError>> {
        Box::pin(async {
            Ok(WebhookResponse {
                status: WebhookHttpStatus::Ok,
                body: "{}".into(),
            })
        })
    }
}

fn router_with(token: Option<&str>, mode: MetricsAuthMode) -> Router {
    let credential = Credential(token.map(|value| Sha256::digest(value).into()));
    let state = ControlPlaneState::new("test", Arc::new(SystemClock)).with_control_auth(
        Arc::new(credential),
        mode,
        65_536,
    );
    let metrics = MetricsProvider::builder()
        .with_prometheus()
        .expect("metrics")
        .build()
        .expect("build");
    build_router(state, metrics)
}

fn router_with_webhook(path: &'static str) -> Result<Router, solen_core::config::ConfigError> {
    let state = ControlPlaneState::new("test", Arc::new(SystemClock))
        .with_webhook(Arc::new(StubWebhook { path }))?;
    let metrics = MetricsProvider::builder()
        .with_prometheus()
        .expect("metrics")
        .build()
        .expect("build");
    Ok(build_router(state, metrics))
}

async fn request(router: &Router, method: &str, uri: &str, headers: &[(&str, &str)]) -> Response {
    let mut builder = Request::builder()
        .method(Method::from_bytes(method.as_bytes()).expect("method"))
        .uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let request = builder.body(Body::empty()).expect("request");
    router.clone().oneshot(request).await.expect("response")
}

async fn body_bytes(response: Response) -> Vec<u8> {
    to_bytes(response.into_body(), 1_048_576)
        .await
        .expect("body")
        .to_vec()
}

async fn body_json(response: Response) -> Value {
    serde_json::from_slice(&body_bytes(response).await).expect("json")
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

fn assert_json_no_store(response: &Response) {
    assert_eq!(
        response
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        response
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/json; charset=utf-8")
    );
}

async fn assert_api_v1_regression(router_protected: &Router, router_unconfigured: &Router) {
    let missing = request(router_protected, "GET", "/api/v1/status", &[]).await;
    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
    assert_json_no_store(&missing);
    assert_eq!(
        missing
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok()),
        Some("Bearer realm=\"solen-control\"")
    );
    assert_eq!(
        body_json(missing).await.pointer("/error/code"),
        Some(&json!("unauthorized"))
    );

    let unknown_without_auth = request(router_protected, "GET", "/api/v1/unknown", &[]).await;
    assert_eq!(unknown_without_auth.status(), StatusCode::UNAUTHORIZED);
    let auth = format!("Bearer {TOKEN}");
    let unknown = request(
        router_protected,
        "GET",
        "/api/v1/unknown",
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
    assert_json_no_store(&unknown);
    assert_eq!(
        body_json(unknown).await.pointer("/error/code"),
        Some(&json!("route_not_found"))
    );

    let wrong_method = request(
        router_protected,
        "POST",
        "/api/v1/status",
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(wrong_method.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_json_no_store(&wrong_method);
    assert_eq!(
        body_json(wrong_method).await.pointer("/error/code"),
        Some(&json!("method_not_allowed"))
    );

    let wrong_method_without_auth = request(router_protected, "POST", "/api/v1/status", &[]).await;
    assert_eq!(wrong_method_without_auth.status(), StatusCode::UNAUTHORIZED);

    let unconfigured = request(
        router_unconfigured,
        "GET",
        "/api/v1/status",
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(unconfigured.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_json_no_store(&unconfigured);
    assert_eq!(
        body_json(unconfigured).await.pointer("/error/code"),
        Some(&json!("control_auth_unconfigured"))
    );

    for path in ["/healthz", "/readyz"] {
        let response = request(router_protected, "GET", path, &[]).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            header_str(response.headers(), "content-type")
                .unwrap_or_default()
                .starts_with("application/json")
        );
        assert_eq!(
            header_str(response.headers(), "cache-control"),
            Some("no-store")
        );
    }
    let metrics = request(router_protected, "GET", "/metrics", &[]).await;
    assert_eq!(metrics.status(), StatusCode::OK);
    assert!(
        !header_str(metrics.headers(), "content-type")
            .unwrap_or_default()
            .to_ascii_lowercase()
            .contains("html")
    );
    let metrics_body = String::from_utf8(body_bytes(metrics).await).expect("metrics utf8");
    assert!(!metrics_body.to_ascii_lowercase().contains("<!doctype"));
}

#[cfg(not(feature = "web-ui"))]
mod headless {
    use super::{
        TOKEN, assert_api_v1_regression, body_bytes, header_str, request, router_with,
        router_with_webhook,
    };
    use axum::http::{StatusCode, header};
    use solen_core::ports::MetricsAuthMode;

    #[tokio::test]
    async fn ui_and_assets_stay_404_without_html_fallback() {
        let router = router_with(Some(TOKEN), MetricsAuthMode::Public);
        for path in [
            "/ui",
            "/ui/",
            "/ui/overview",
            "/web/assets/app-7d1e4b2a.js",
            "/web/assets",
            "/web/assets/",
            "/web/assets/missing.js",
        ] {
            let response = request(&router, "GET", path, &[]).await;
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
            assert!(
                !header_str(response.headers(), "content-type")
                    .unwrap_or_default()
                    .contains("text/html"),
                "{path} must never return HTML"
            );
            let bytes = body_bytes(response).await;
            assert!(
                !String::from_utf8_lossy(&bytes)
                    .to_ascii_lowercase()
                    .contains("<!doctype")
            );
        }
        for path in ["/web/assets/missing.js", "/web/assets", "/web/assets/"] {
            let response = request(&router, "GET", path, &[]).await;
            assert_eq!(
                response
                    .headers()
                    .get(header::CACHE_CONTROL)
                    .and_then(|v| v.to_str().ok()),
                Some("no-store"),
                "{path}"
            );
        }
    }

    #[tokio::test]
    async fn api_v1_regression_and_public_probes_are_not_html() {
        let protected = router_with(Some(TOKEN), MetricsAuthMode::Public);
        let unconfigured = router_with(None, MetricsAuthMode::RequireBearer);
        assert_api_v1_regression(&protected, &unconfigured).await;
        let webhook = router_with_webhook("/callback").expect("webhook");
        let post = request(&webhook, "POST", "/callback", &[]).await;
        assert_eq!(post.status(), StatusCode::OK);
        assert_eq!(
            header_str(post.headers(), "content-type"),
            Some("application/json; charset=utf-8")
        );
        assert_eq!(body_bytes(post).await, b"{}");
        let get = request(&webhook, "GET", "/callback", &[]).await;
        assert_eq!(get.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            header_str(get.headers(), "content-type"),
            Some("application/json; charset=utf-8")
        );
        assert_ne!(
            header_str(get.headers(), "content-type"),
            Some("text/html; charset=utf-8")
        );
    }
}

#[cfg(feature = "web-ui")]
mod embedded {
    use super::gzip_decode::decode_gzip;
    use super::{
        CSP, TOKEN, assert_api_v1_regression, body_bytes, body_json, header_str, request,
        router_with, router_with_webhook,
    };
    use axum::http::{StatusCode, header};
    use serde_json::json;
    use solen_control::web_ui_mount_conflict;
    use solen_core::ports::MetricsAuthMode;
    use std::path::PathBuf;

    fn active_dist_dir() -> PathBuf {
        if let Some(path) = std::env::var_os("SOLEN_WEB_DIST").filter(|v| !v.is_empty()) {
            return PathBuf::from(path);
        }
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../frontend/dist")
    }

    fn dist_file(relative: &str) -> Vec<u8> {
        std::fs::read(active_dist_dir().join(relative)).expect("embedded dist file")
    }

    fn manifest_entries() -> Vec<String> {
        let raw = std::fs::read_to_string(active_dist_dir().join("assets-manifest.sha256"))
            .expect("assets-manifest.sha256");
        raw.lines()
            .filter_map(|line| {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    return None;
                }
                line.split_once("  ").map(|(_, path)| path.to_owned())
            })
            .collect()
    }

    fn is_hashed_asset(rel: &str) -> bool {
        let Some((_, file_name)) = rel.rsplit_once('/') else {
            return false;
        };
        let Some((stem, _)) = file_name.rsplit_once('.') else {
            return false;
        };
        let Some((_, suffix)) = stem.rsplit_once(['-', '.']) else {
            return false;
        };
        (8..=64).contains(&suffix.len())
            && suffix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            && suffix.bytes().any(|b| b.is_ascii_digit())
    }

    fn has_ext(rel: &str, expected: &str) -> bool {
        std::path::Path::new(rel)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case(expected))
    }

    fn find_hashed_js_asset() -> String {
        manifest_entries()
            .into_iter()
            .find(|rel| rel.starts_with("assets/") && has_ext(rel, "js") && is_hashed_asset(rel))
            .expect("embedded dist must contain a content-hashed JS asset")
    }

    fn find_identity_only_asset() -> Option<(String, &'static str)> {
        manifest_entries().into_iter().find_map(|rel| {
            if !rel.starts_with("assets/") {
                return None;
            }
            if has_ext(&rel, "webp") {
                Some((rel, "image/webp"))
            } else if has_ext(&rel, "png") {
                Some((rel, "image/png"))
            } else if has_ext(&rel, "ico") {
                Some((rel, "image/x-icon"))
            } else {
                None
            }
        })
    }

    #[tokio::test]
    async fn ui_redirect_and_index_emit_security_headers() {
        let router = router_with(Some(TOKEN), MetricsAuthMode::Public);
        for method in ["GET", "HEAD"] {
            let redirect = request(&router, method, "/ui", &[]).await;
            assert_eq!(redirect.status(), StatusCode::PERMANENT_REDIRECT);
            assert_eq!(header_str(redirect.headers(), "location"), Some("/ui/"));
            assert_eq!(
                header_str(redirect.headers(), "cache-control"),
                Some("no-store")
            );
        }

        let index = request(&router, "GET", "/ui/", &[]).await;
        assert_eq!(index.status(), StatusCode::OK);
        assert_eq!(
            header_str(index.headers(), "content-type"),
            Some("text/html; charset=utf-8")
        );
        assert_eq!(
            header_str(index.headers(), "cache-control"),
            Some("no-store")
        );
        assert_eq!(
            header_str(index.headers(), "content-security-policy"),
            Some(CSP)
        );
        assert_eq!(
            header_str(index.headers(), "x-content-type-options"),
            Some("nosniff")
        );
        assert_eq!(
            header_str(index.headers(), "referrer-policy"),
            Some("no-referrer")
        );
        assert_eq!(
            header_str(index.headers(), "permissions-policy"),
            Some("camera=(), microphone=(), geolocation=()")
        );
        assert_eq!(header_str(index.headers(), "vary"), Some("Accept-Encoding"));
        assert!(index.headers().get(header::CONTENT_ENCODING).is_none());
        let etag = header_str(index.headers(), "etag")
            .expect("etag")
            .to_owned();
        assert!(etag.starts_with('"') && etag.ends_with('"') && etag.len() == 66);
        assert_eq!(body_bytes(index).await, dist_file("index.html"));

        let head = request(&router, "HEAD", "/ui/", &[]).await;
        assert_eq!(head.status(), StatusCode::OK);
        assert_eq!(
            header_str(head.headers(), "content-security-policy"),
            Some(CSP)
        );
        assert!(body_bytes(head).await.is_empty());

        let unknown = request(&router, "GET", "/ui/overview", &[]).await;
        assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
        assert!(
            !header_str(unknown.headers(), "content-type")
                .unwrap_or_default()
                .contains("text/html")
        );
    }

    #[tokio::test]
    async fn assets_negotiate_gzip_weights_and_cache_headers() {
        let router = router_with(Some(TOKEN), MetricsAuthMode::Public);
        let js_rel = find_hashed_js_asset();
        let js_path = format!("/web/{js_rel}");
        let js = dist_file(&js_rel);

        let identity = request(&router, "GET", &js_path, &[]).await;
        assert_eq!(identity.status(), StatusCode::OK);
        assert_eq!(
            header_str(identity.headers(), "content-type"),
            Some("text/javascript; charset=utf-8")
        );
        assert_eq!(
            header_str(identity.headers(), "cache-control"),
            Some("public, max-age=31536000, immutable")
        );
        assert_eq!(
            header_str(identity.headers(), "vary"),
            Some("Accept-Encoding")
        );
        assert_eq!(
            header_str(identity.headers(), "x-content-type-options"),
            Some("nosniff")
        );
        assert!(identity.headers().get(header::CONTENT_ENCODING).is_none());
        let identity_etag = header_str(identity.headers(), "etag")
            .expect("etag")
            .to_owned();
        assert_eq!(body_bytes(identity).await, js);

        let gzip = request(&router, "GET", &js_path, &[("accept-encoding", "gzip")]).await;
        assert_eq!(gzip.status(), StatusCode::OK);
        assert_eq!(header_str(gzip.headers(), "content-encoding"), Some("gzip"));
        assert_eq!(
            header_str(gzip.headers(), "content-type"),
            Some("text/javascript; charset=utf-8")
        );
        assert_eq!(header_str(gzip.headers(), "vary"), Some("Accept-Encoding"));
        let gzip_etag = header_str(gzip.headers(), "etag").expect("etag").to_owned();
        assert_ne!(gzip_etag, identity_etag);
        let gzip_bytes = body_bytes(gzip).await;
        assert!(gzip_bytes.len() < js.len());
        assert_eq!(decode_gzip(&gzip_bytes).expect("decode"), js);
    }

    #[tokio::test]
    async fn assets_accept_rfc_qvalues_and_reject_invalid_weights() {
        let router = router_with(Some(TOKEN), MetricsAuthMode::Public);
        let asset = find_hashed_js_asset();
        let path = format!("/web/{asset}");
        let js = dist_file(&asset);
        for weight in ["1", "1.", "1.0", "1.00", "1.000", "0.8", "0.01", "0.001"] {
            let value = format!("gzip;q={weight}, identity;q=0");
            let response = request(&router, "GET", &path, &[("accept-encoding", &value)]).await;
            assert_eq!(response.status(), StatusCode::OK, "{value}");
            assert_eq!(
                header_str(response.headers(), "content-encoding"),
                Some("gzip")
            );
            assert_eq!(decode_gzip(&body_bytes(response).await).expect("gzip"), js);
        }
        for value in ["identity;q=1.0", "gzip;q=0., identity;q=1.000"] {
            let response = request(&router, "GET", &path, &[("accept-encoding", value)]).await;
            assert_eq!(response.status(), StatusCode::OK, "{value}");
            assert!(response.headers().get(header::CONTENT_ENCODING).is_none());
            assert_eq!(body_bytes(response).await, js);
        }
        for weight in [
            "0", "0.", "1.001", "1.0000", "0.1234", "0.x", "1.a", "2", ".5",
        ] {
            let value = format!("gzip;q={weight}, identity;q=0");
            let response = request(&router, "GET", &path, &[("accept-encoding", &value)]).await;
            assert_eq!(response.status(), StatusCode::NOT_ACCEPTABLE, "{value}");
            assert!(response.headers().get(header::CONTENT_ENCODING).is_none());
        }
    }

    #[tokio::test]
    async fn assets_honor_weights_rejections_and_identity_only_formats() {
        let router = router_with(Some(TOKEN), MetricsAuthMode::Public);
        let js_rel = find_hashed_js_asset();
        let js_path = format!("/web/{js_rel}");
        let js = dist_file(&js_rel);

        let weighted = request(
            &router,
            "GET",
            &js_path,
            &[("accept-encoding", "gzip, deflate, br")],
        )
        .await;
        assert_eq!(
            header_str(weighted.headers(), "content-encoding"),
            Some("gzip")
        );

        let refused = request(&router, "GET", &js_path, &[("accept-encoding", "gzip;q=0")]).await;
        assert!(refused.headers().get(header::CONTENT_ENCODING).is_none());
        assert_eq!(body_bytes(refused).await, js);

        let prefer_identity = request(
            &router,
            "GET",
            &js_path,
            &[("accept-encoding", "gzip;q=0.5, identity;q=1")],
        )
        .await;
        assert!(
            prefer_identity
                .headers()
                .get(header::CONTENT_ENCODING)
                .is_none()
        );

        let only_gzip = request(
            &router,
            "GET",
            &js_path,
            &[("accept-encoding", "identity;q=0, gzip;q=0.8")],
        )
        .await;
        assert_eq!(
            header_str(only_gzip.headers(), "content-encoding"),
            Some("gzip")
        );

        let not_acceptable = request(
            &router,
            "GET",
            &js_path,
            &[("accept-encoding", "identity;q=0, gzip;q=0")],
        )
        .await;
        assert_eq!(not_acceptable.status(), StatusCode::NOT_ACCEPTABLE);
        assert_eq!(
            header_str(not_acceptable.headers(), "cache-control"),
            Some("no-store")
        );

        let unknown_encoding =
            request(&router, "GET", &js_path, &[("accept-encoding", "br")]).await;
        assert!(
            unknown_encoding
                .headers()
                .get(header::CONTENT_ENCODING)
                .is_none()
        );
        assert_eq!(body_bytes(unknown_encoding).await, js);

        if let Some((bin_rel, expected_ct)) = find_identity_only_asset() {
            let bin_path = format!("/web/{bin_rel}");
            let bin = request(&router, "GET", &bin_path, &[("accept-encoding", "gzip")]).await;
            assert_eq!(bin.status(), StatusCode::OK);
            assert!(bin.headers().get(header::CONTENT_ENCODING).is_none());
            assert_eq!(header_str(bin.headers(), "content-type"), Some(expected_ct));
            if is_hashed_asset(&bin_rel) {
                assert_eq!(
                    header_str(bin.headers(), "cache-control"),
                    Some("public, max-age=31536000, immutable")
                );
            }
            let bin_refused = request(
                &router,
                "GET",
                &bin_path,
                &[("accept-encoding", "identity;q=0")],
            )
            .await;
            assert_eq!(bin_refused.status(), StatusCode::NOT_ACCEPTABLE);
        }

        let theme = request(&router, "GET", "/web/assets/theme-init.js", &[]).await;
        assert_eq!(theme.status(), StatusCode::OK);
        assert_eq!(
            header_str(theme.headers(), "cache-control"),
            Some("no-store")
        );

        let head_asset = request(&router, "HEAD", &js_path, &[]).await;
        assert_eq!(head_asset.status(), StatusCode::OK);
        assert!(body_bytes(head_asset).await.is_empty());
    }

    #[tokio::test]
    async fn missing_paths_and_api_routes_are_not_swallowed_by_ui() {
        let router = router_with(Some(TOKEN), MetricsAuthMode::Public);
        for path in [
            "/web/assets/nonexistent-12345678.js",
            "/web/assets/",
            "/web/assets",
        ] {
            let response = request(&router, "GET", path, &[]).await;
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
            assert_eq!(
                header_str(response.headers(), "cache-control"),
                Some("no-store")
            );
            assert!(
                !header_str(response.headers(), "content-type")
                    .unwrap_or_default()
                    .contains("text/html")
            );
        }
        let protected = router_with(Some(TOKEN), MetricsAuthMode::Public);
        let unconfigured = router_with(None, MetricsAuthMode::RequireBearer);
        assert_api_v1_regression(&protected, &unconfigured).await;
        let webhook = router_with_webhook("/callback").expect("webhook");
        let index = request(&webhook, "GET", "/ui/", &[]).await;
        assert_eq!(index.status(), StatusCode::OK);
        let post = request(&webhook, "POST", "/callback", &[]).await;
        assert_eq!(post.status(), StatusCode::OK);
        assert_eq!(body_bytes(post).await, b"{}");
        let status = request(&webhook, "GET", "/api/v1/status", &[]).await;
        assert_eq!(status.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            body_json(status).await.pointer("/error/code"),
            Some(&json!("control_auth_unconfigured"))
        );
    }

    #[test]
    fn mount_conflicts_with_ui_are_rejected_at_startup() {
        assert!(web_ui_mount_conflict("/ui"));
        assert!(web_ui_mount_conflict("/ui/"));
        assert!(web_ui_mount_conflict("/ui/nested"));
        assert!(web_ui_mount_conflict("/web/assets"));
        assert!(web_ui_mount_conflict("/web/assets/app.js"));
        assert!(!web_ui_mount_conflict("/channels/onebot/ws"));
        assert!(!web_ui_mount_conflict("/ui-extra"));
        assert!(!web_ui_mount_conflict("/webhooks/ui"));
        assert!(!web_ui_mount_conflict("/callback"));

        for path in ["/ui", "/ui/nested", "/web/assets/x"] {
            assert!(
                router_with_webhook(path).is_err(),
                "expected conflict rejection for {path}"
            );
        }
        for path in ["/callback", "/channels/feishu/webhook", "/ui-extra"] {
            assert!(
                router_with_webhook(path).is_ok(),
                "expected acceptance for {path}"
            );
        }
    }
}

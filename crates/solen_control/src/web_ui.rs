//! Embedded `web-ui` static serving with deterministic routes, CSP and compression negotiation.
mod embedded {
    include!(concat!(env!("OUT_DIR"), "/web_assets.rs"));
}

use axum::{
    Router,
    body::Body,
    extract::Path,
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    response::Response,
    routing::get,
};

const CONTENT_SECURITY_POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";
const REFERRER_POLICY: &str = "no-referrer";
const PERMISSIONS_POLICY: &str = "camera=(), microphone=(), geolocation=()";
const IMMUTABLE_CACHE: &str = "public, max-age=31536000, immutable";
const NO_STORE: &str = "no-store";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EncodingChoice {
    Gzip,
    Identity,
    NotAcceptable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GzipSupport {
    Available,
    IdentityOnly,
}

fn parse_q(raw: &str) -> Option<u16> {
    let raw = raw.trim();
    // RFC 9110 §12.4.2 permits an empty fraction and only zeroes after 1.
    let (whole, rest) = raw.split_once('.').unwrap_or((raw, ""));
    if rest.len() > 3 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if whole == "1" {
        return rest.bytes().all(|b| b == b'0').then_some(1000);
    }
    if whole != "0" {
        return None;
    }
    let mut value = 0u16;
    let mut digits = 0u32;
    for byte in rest.bytes() {
        value = value
            .saturating_mul(10)
            .saturating_add(u16::from(byte.saturating_sub(b'0')));
        digits = digits.saturating_add(1);
    }
    while digits < 3 {
        value = value.saturating_mul(10);
        digits = digits.saturating_add(1);
    }
    Some(value)
}

#[cfg(test)]
#[test]
fn qvalues_preserve_thousandths_and_distinguish_zero_from_invalid() {
    for (raw, expected) in [
        ("0", 0),
        ("0.", 0),
        ("0.1", 100),
        ("0.12", 120),
        ("0.123", 123),
        ("1.", 1000),
        ("1.000", 1000),
    ] {
        assert_eq!(parse_q(raw), Some(expected), "{raw}");
    }
    for raw in ["", "00", ".5", "1.001", "1.0000", "0.1234", "0.x", "0.."] {
        assert_eq!(parse_q(raw), None, "{raw}");
    }
}

fn negotiate(headers: &HeaderMap, support: GzipSupport) -> EncodingChoice {
    let gzip_available = matches!(support, GzipSupport::Available);
    let mut present = false;
    let mut gzip_q: Option<u16> = None;
    let mut identity_q: Option<u16> = None;
    let mut wildcard_q: Option<u16> = None;
    for value in &headers.get_all(header::ACCEPT_ENCODING) {
        present = true;
        let Ok(text) = value.to_str() else {
            return EncodingChoice::NotAcceptable;
        };
        for item in text.split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            let mut parts = item.split(';');
            let token = parts.next().unwrap_or_default().trim().to_ascii_lowercase();
            if token.is_empty() {
                continue;
            }
            let mut quality = 1000u16;
            let mut valid = true;
            for parameter in parts {
                let parameter = parameter.trim();
                let Some((key, raw)) = parameter.split_once('=') else {
                    continue;
                };
                if key.trim().eq_ignore_ascii_case("q") {
                    match parse_q(raw) {
                        Some(value) => quality = value,
                        None => valid = false,
                    }
                }
            }
            if !valid {
                quality = 0;
            }
            match token.as_str() {
                "gzip" => gzip_q = Some(quality),
                "identity" => identity_q = Some(quality),
                "*" => wildcard_q = Some(quality),
                _ => {}
            }
        }
    }
    if !present {
        return EncodingChoice::Identity;
    }
    let gzip_quality = gzip_q.or(wildcard_q).unwrap_or(0);
    let identity_quality = identity_q.unwrap_or_else(|| {
        if wildcard_q == Some(0) {
            0
        } else {
            wildcard_q.unwrap_or(1000)
        }
    });
    if gzip_available && gzip_quality > 0 && gzip_quality >= identity_quality {
        return EncodingChoice::Gzip;
    }
    if identity_quality > 0 {
        return EncodingChoice::Identity;
    }
    if gzip_available && gzip_quality > 0 {
        return EncodingChoice::Gzip;
    }
    EncodingChoice::NotAcceptable
}

fn insert_header(response: &mut Response, name: header::HeaderName, value: &str) {
    if let Ok(value) = HeaderValue::from_str(value) {
        response.headers_mut().insert(name, value);
    }
}

fn apply_security_headers(response: &mut Response) {
    insert_header(
        response,
        HeaderName::from_static("content-security-policy"),
        CONTENT_SECURITY_POLICY,
    );
    insert_header(response, header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    insert_header(
        response,
        HeaderName::from_static("referrer-policy"),
        REFERRER_POLICY,
    );
    insert_header(
        response,
        HeaderName::from_static("permissions-policy"),
        PERMISSIONS_POLICY,
    );
}

fn response_with_body(
    status: StatusCode,
    content_type: &str,
    cache_control: &str,
    etag: &str,
    encoding: Option<&str>,
    bytes: &'static [u8],
) -> Response {
    let mut response = Response::new(Body::from(bytes));
    *response.status_mut() = status;
    insert_header(&mut response, header::CONTENT_TYPE, content_type);
    insert_header(&mut response, header::CACHE_CONTROL, cache_control);
    insert_header(&mut response, header::ETAG, etag);
    insert_header(&mut response, header::VARY, "Accept-Encoding");
    if let Some(encoding) = encoding {
        insert_header(&mut response, header::CONTENT_ENCODING, encoding);
    }
    apply_security_headers(&mut response);
    response
}

fn empty_error_response(status: StatusCode) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    insert_header(&mut response, header::CACHE_CONTROL, NO_STORE);
    insert_header(&mut response, header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    response
}

fn serve(
    asset: &embedded::EmbeddedAsset,
    headers: &HeaderMap,
    cache_control: &'static str,
) -> Response {
    let support = if asset.gzip.is_some() {
        GzipSupport::Available
    } else {
        GzipSupport::IdentityOnly
    };
    match negotiate(headers, support) {
        EncodingChoice::Gzip => {
            if let Some(gzip) = asset.gzip.as_ref() {
                response_with_body(
                    StatusCode::OK,
                    asset.content_type,
                    cache_control,
                    gzip.etag,
                    Some("gzip"),
                    gzip.bytes,
                )
            } else {
                response_with_body(
                    StatusCode::OK,
                    asset.content_type,
                    cache_control,
                    asset.identity.etag,
                    None,
                    asset.identity.bytes,
                )
            }
        }
        EncodingChoice::Identity => response_with_body(
            StatusCode::OK,
            asset.content_type,
            cache_control,
            asset.identity.etag,
            None,
            asset.identity.bytes,
        ),
        EncodingChoice::NotAcceptable => empty_error_response(StatusCode::NOT_ACCEPTABLE),
    }
}

async fn ui_redirect() -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::PERMANENT_REDIRECT;
    insert_header(&mut response, header::LOCATION, "/ui/");
    insert_header(&mut response, header::CACHE_CONTROL, NO_STORE);
    insert_header(&mut response, header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    response
}

async fn ui_index(headers: HeaderMap) -> Response {
    serve(&embedded::INDEX_HTML, &headers, NO_STORE)
}

async fn serve_asset(Path(path): Path<String>, headers: HeaderMap) -> Response {
    let target = format!("/web/assets/{path}");
    let asset = embedded::ASSETS
        .binary_search_by(|candidate| candidate.path.cmp(target.as_str()))
        .ok()
        .and_then(|index| embedded::ASSETS.get(index));
    match asset {
        Some(asset) => serve(
            asset,
            &headers,
            if asset.immutable {
                IMMUTABLE_CACHE
            } else {
                NO_STORE
            },
        ),
        None => missing_asset_response(),
    }
}

async fn missing_asset() -> Response {
    missing_asset_response()
}

fn missing_asset_response() -> Response {
    let mut response = Response::new(Body::from("not found"));
    *response.status_mut() = StatusCode::NOT_FOUND;
    insert_header(
        &mut response,
        header::CONTENT_TYPE,
        "text/plain; charset=utf-8",
    );
    insert_header(&mut response, header::CACHE_CONTROL, NO_STORE);
    insert_header(&mut response, header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    response
}

pub(crate) fn router() -> Router {
    Router::new()
        .route("/ui", get(ui_redirect))
        .route("/ui/", get(ui_index))
        .route("/web/assets", get(missing_asset))
        .route("/web/assets/", get(missing_asset))
        .route("/web/assets/{*path}", get(serve_asset))
}

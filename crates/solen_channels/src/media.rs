//! SSRF-guarded on-demand in-memory image fetcher for `solen_channels` (RFC 0002 Decision #7).
//!
//! Shares Layer 0 [`solen_core::net_policy`] CIDR & scheme rules, pins pre-resolved DNS addresses
//! to prevent DNS rebinding, validates redirects hop-by-hop, enforces the `5 MiB` memory ceiling
//! via streaming reads, and never writes media files to local disk.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use aster_forge_http::{
    HttpClient, HttpClientBuildError, HttpTransportError, ResponseBodyError,
    read_reqwest_body_limited,
};
use http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, LOCATION, PROXY_AUTHORIZATION};
use http::{HeaderMap, StatusCode};
use solen_core::content::{BoundedImage, ContentError, MAX_INLINE_IMAGE_BYTES};
use solen_core::net_policy::{
    NetPolicyError, validate_http_scheme, validate_no_embedded_credentials, validate_public_ip,
    validate_redirect_transition,
};
use solen_core::ports::BoxFuture;
use thiserror::Error;
use url::{Host, Url};

/// Maximum redirect hops followed when fetching an inbound image.
pub const MAX_IMAGE_REDIRECTS: usize = 5;
/// Default connect timeout for image fetches.
pub const DEFAULT_IMAGE_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default total timeout for image fetches.
pub const DEFAULT_IMAGE_TIMEOUT: Duration = Duration::from_secs(10);

/// Errors produced during SSRF-guarded image fetching.
#[derive(Debug, Error)]
pub enum ImageFetchError {
    /// Pure Layer 0 network policy rejected URL syntax, scheme, credentials, downgrade, or IP.
    #[error(transparent)]
    Policy(#[from] NetPolicyError),
    /// DNS lookup failed.
    #[error("image DNS lookup failed: {detail}")]
    DnsFailed {
        /// Safe diagnostic detail.
        detail: String,
    },
    /// DNS returned zero IP addresses.
    #[error("image DNS lookup returned zero addresses")]
    EmptyDns,
    /// Redirect hops exceeded limit or `Location` header was invalid.
    #[error("image redirect rejected: {detail}")]
    RedirectRejected {
        /// Safe reason.
        detail: &'static str,
    },
    /// Upstream returned non-2xx HTTP status.
    #[error("image server returned HTTP {status}")]
    HttpStatus {
        /// HTTP status code.
        status: u16,
    },
    /// Streamed image bytes exceeded configured/hard `5 MiB` ceiling.
    #[error("image exceeded {limit} byte limit")]
    TooLarge {
        /// Enforced byte limit.
        limit: usize,
    },
    /// Image MIME type or payload failed [`BoundedImage`] invariants.
    #[error(transparent)]
    InvalidContent(#[from] ContentError),
    /// HTTP client builder failure.
    #[error("failed building pinned image HTTP client: {0}")]
    ClientBuild(#[from] HttpClientBuildError),
    /// Network transport error.
    #[error("image HTTP transport failed: {0}")]
    Transport(#[from] HttpTransportError),
}

impl ImageFetchError {
    /// Returns a concise, safe, URL-free degradation reason for placeholder text.
    #[must_use]
    pub const fn safe_degrade_reason(&self) -> &'static str {
        match self {
            Self::Policy(_) => "blocked_by_ssrf_policy",
            Self::TooLarge { .. } => "exceeds_5mib_limit",
            Self::InvalidContent(_) => "unsupported_image_mime",
            Self::DnsFailed { .. } | Self::EmptyDns => "dns_unavailable",
            Self::RedirectRejected { .. } => "redirect_rejected",
            Self::HttpStatus { .. } => "upstream_http_error",
            Self::ClientBuild(_) | Self::Transport(_) => "fetch_unavailable",
        }
    }
}

/// Injectable async DNS resolver for deterministic SSRF/DNS-pinning tests.
pub trait ImageDnsResolver: Send + Sync {
    /// Resolves `(host, port)` into socket addresses prior to connection.
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, Result<Vec<SocketAddr>, ImageFetchError>>;
}

/// Default production DNS resolver backed by Tokio's OS resolver.
#[derive(Debug, Default)]
pub struct TokioImageDnsResolver;

impl ImageDnsResolver for TokioImageDnsResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, Result<Vec<SocketAddr>, ImageFetchError>> {
        Box::pin(async move {
            let iter = tokio::net::lookup_host((host, port)).await.map_err(|err| {
                ImageFetchError::DnsFailed {
                    detail: format!("lookup failed ({})", err.kind()),
                }
            })?;
            Ok(iter.collect())
        })
    }
}

/// Abstraction over SSRF-guarded bounded image fetching (supports synthetic test doubles in L3).
pub trait ImageFetchPort: Send + Sync {
    /// Fetches an image from `url` strictly in memory up to `max_bytes` (`<= 5 MiB`).
    fn fetch_image<'a>(
        &'a self,
        url: &'a str,
        max_bytes: usize,
    ) -> BoxFuture<'a, Result<BoundedImage, ImageFetchError>>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoopbackMode {
    Deny,
    #[cfg(test)]
    AllowForTest,
}

/// Production SSRF-hardened bounded image fetcher using Layer 0 [`solen_core::net_policy`].
#[derive(Clone)]
pub struct ImageFetcher {
    dns: Arc<dyn ImageDnsResolver>,
    connect_timeout: Duration,
    timeout: Duration,
    max_redirects: usize,
    user_agent: String,
    loopback_mode: LoopbackMode,
}

impl Default for ImageFetcher {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for ImageFetcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImageFetcher")
            .field("connect_timeout", &self.connect_timeout)
            .field("timeout", &self.timeout)
            .field("max_redirects", &self.max_redirects)
            .finish_non_exhaustive()
    }
}

impl ImageFetcher {
    /// Constructs a production image fetcher that blocks all non-public IPs Fail-Closed.
    #[must_use]
    pub fn new() -> Self {
        Self {
            dns: Arc::new(TokioImageDnsResolver),
            connect_timeout: DEFAULT_IMAGE_CONNECT_TIMEOUT,
            timeout: DEFAULT_IMAGE_TIMEOUT,
            max_redirects: MAX_IMAGE_REDIRECTS,
            user_agent: concat!("solen-channels/", env!("CARGO_PKG_VERSION")).to_owned(),
            loopback_mode: LoopbackMode::Deny,
        }
    }

    /// Overrides the DNS resolver for deterministic multi-IP SSRF tests.
    #[must_use]
    pub fn with_dns_resolver(mut self, resolver: Arc<dyn ImageDnsResolver>) -> Self {
        self.dns = resolver;
        self
    }

    /// Test-only hook permitting loopback targets against local mock image servers.
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn with_allow_loopback_for_test(mut self) -> Self {
        self.loopback_mode = LoopbackMode::AllowForTest;
        self
    }

    /// Fetches a remote image into memory with DNS pinning, hop-by-hop redirect validation,
    /// `<= 5 MiB` bounded streaming, and strict MIME validation.
    ///
    /// # Errors
    /// Returns [`ImageFetchError`] if SSRF policy, network, size limit, or MIME checks fail.
    pub async fn fetch(
        &self,
        raw_url: &str,
        max_bytes: usize,
    ) -> Result<BoundedImage, ImageFetchError> {
        let cap = max_bytes.clamp(1, MAX_INLINE_IMAGE_BYTES);
        let mut current_url = parse_initial_url(raw_url)?;
        let mut headers = HeaderMap::new();

        for hop in 0..=self.max_redirects {
            let client = self.build_pinned_client(&current_url).await?;
            let response = client
                .get(current_url.as_str())
                .timeout(self.timeout)
                .headers(headers.clone())
                .send()
                .await
                .map_err(|err| ImageFetchError::Transport(HttpTransportError::from(err)))?;

            let status = response.status();
            if is_redirect(status) {
                if hop >= self.max_redirects {
                    return Err(ImageFetchError::RedirectRejected {
                        detail: "max_redirects_exceeded",
                    });
                }
                let next_url = resolve_next_redirect(&current_url, response.headers())?;
                if !same_origin(&current_url, &next_url) {
                    headers.remove(AUTHORIZATION);
                    headers.remove(COOKIE);
                    headers.remove(PROXY_AUTHORIZATION);
                }
                current_url = next_url;
                continue;
            }

            if !status.is_success() {
                return Err(ImageFetchError::HttpStatus {
                    status: status.as_u16(),
                });
            }

            let declared_mime = response
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(|raw| raw.split(';').next().unwrap_or(raw).trim().to_owned());

            let bytes =
                read_reqwest_body_limited(response, cap)
                    .await
                    .map_err(|err| match err {
                        ResponseBodyError::TooLarge { limit } => {
                            ImageFetchError::TooLarge { limit }
                        }
                        ResponseBodyError::Read(transport) => ImageFetchError::Transport(transport),
                    })?;

            let mime = resolve_image_mime(declared_mime.as_deref(), &bytes);
            return Ok(BoundedImage::new(mime, bytes)?);
        }

        Err(ImageFetchError::RedirectRejected {
            detail: "max_redirects_exceeded",
        })
    }

    async fn build_pinned_client(&self, url: &Url) -> Result<HttpClient, ImageFetchError> {
        let port = url.port_or_known_default().ok_or_else(|| {
            ImageFetchError::Policy(NetPolicyError::InvalidUrl {
                detail: "unable to determine target port".to_owned(),
            })
        })?;
        let mut builder = HttpClient::builder()
            .user_agent(self.user_agent.clone())
            .connect_timeout(self.connect_timeout)
            .read_timeout(self.timeout)
            .timeout(self.timeout)
            .no_proxy();

        match url.host() {
            Some(Host::Ipv4(v4)) => self.validate_ip(IpAddr::V4(v4))?,
            Some(Host::Ipv6(v6)) => self.validate_ip(IpAddr::V6(v6))?,
            Some(Host::Domain(domain)) => {
                let addrs = self.dns.resolve(domain, port).await?;
                if addrs.is_empty() {
                    return Err(ImageFetchError::EmptyDns);
                }
                for addr in &addrs {
                    self.validate_ip(addr.ip())?;
                }
                builder = builder.resolve_to_addrs(domain, &addrs);
            }
            None => {
                return Err(ImageFetchError::Policy(NetPolicyError::InvalidUrl {
                    detail: "URL missing host".to_owned(),
                }));
            }
        }
        Ok(builder.build()?)
    }

    fn validate_ip(&self, ip: IpAddr) -> Result<(), ImageFetchError> {
        match self.loopback_mode {
            LoopbackMode::Deny => Ok(validate_public_ip(ip)?),
            #[cfg(test)]
            LoopbackMode::AllowForTest => {
                if ip.is_loopback() {
                    Ok(())
                } else {
                    Ok(validate_public_ip(ip)?)
                }
            }
        }
    }
}

impl ImageFetchPort for ImageFetcher {
    fn fetch_image<'a>(
        &'a self,
        url: &'a str,
        max_bytes: usize,
    ) -> BoxFuture<'a, Result<BoundedImage, ImageFetchError>> {
        Box::pin(async move { self.fetch(url, max_bytes).await })
    }
}

fn parse_initial_url(raw: &str) -> Result<Url, ImageFetchError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ImageFetchError::Policy(NetPolicyError::InvalidUrl {
            detail: "image URL must not be empty".to_owned(),
        }));
    }
    let parsed = Url::parse(trimmed).map_err(|err| {
        ImageFetchError::Policy(NetPolicyError::InvalidUrl {
            detail: format!("malformed image URL: {err}"),
        })
    })?;
    validate_http_scheme(parsed.scheme())?;
    validate_no_embedded_credentials(parsed.username(), parsed.password())?;
    if parsed.host().is_none() {
        return Err(ImageFetchError::Policy(NetPolicyError::InvalidUrl {
            detail: "image URL missing host".to_owned(),
        }));
    }
    Ok(parsed)
}

fn resolve_next_redirect(current: &Url, headers: &HeaderMap) -> Result<Url, ImageFetchError> {
    let raw_loc = headers.get(LOCATION).and_then(|v| v.to_str().ok()).ok_or(
        ImageFetchError::RedirectRejected {
            detail: "missing_location",
        },
    )?;
    let next = current
        .join(raw_loc)
        .map_err(|_err| ImageFetchError::RedirectRejected {
            detail: "invalid_location",
        })?;
    validate_redirect_transition(current.scheme(), next.scheme())?;
    validate_no_embedded_credentials(next.username(), next.password())?;
    Ok(next)
}

const fn is_redirect(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

fn same_origin(left: &Url, right: &Url) -> bool {
    left.scheme() == right.scheme()
        && left.host_str() == right.host_str()
        && left.port_or_known_default() == right.port_or_known_default()
}

fn resolve_image_mime(declared: Option<&str>, bytes: &[u8]) -> String {
    if let Some(mime) = declared {
        let lower = mime.trim().to_ascii_lowercase();
        if lower.starts_with("image/") {
            return lower;
        }
        // Only fall back to magic-byte sniffing when the server sent a generic binary type.
        if !lower.is_empty()
            && lower != "application/octet-stream"
            && lower != "binary/octet-stream"
        {
            return lower;
        }
    }
    sniff_image_magic(bytes)
        .unwrap_or("application/octet-stream")
        .to_owned()
}

fn sniff_image_magic(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Some("image/png");
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some("image/jpeg");
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some("image/gif");
    }
    if bytes.len() >= 12 && bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP") {
        return Some("image/webp");
    }
    None
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    use axum::Router;
    use axum::http::{StatusCode, header};
    use axum::response::IntoResponse;
    use axum::routing::get;
    use solen_core::content::MAX_INLINE_IMAGE_BYTES;
    use solen_core::net_policy::NetPolicyError;
    use solen_core::ports::BoxFuture;
    use tokio::net::TcpListener;

    use super::{ImageDnsResolver, ImageFetchError, ImageFetcher};

    struct StaticDns(Vec<SocketAddr>);

    impl ImageDnsResolver for StaticDns {
        fn resolve<'a>(
            &'a self,
            _host: &'a str,
            _port: u16,
        ) -> BoxFuture<'a, Result<Vec<SocketAddr>, ImageFetchError>> {
            let addrs = self.0.clone();
            Box::pin(async move { Ok(addrs) })
        }
    }

    #[tokio::test]
    async fn blocks_private_loopback_imds_and_mixed_dns_images() {
        let fetcher = ImageFetcher::new();
        for blocked_url in [
            "http://127.0.0.1:8080/secret.png",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5/internal.jpg",
            "http://[::1]:8080/a.png",
            "file:///etc/passwd",
            "https://user:pass@example.com/img.png",
        ] {
            let err = fetcher
                .fetch(blocked_url, MAX_INLINE_IMAGE_BYTES)
                .await
                .expect_err("non-public or invalid image URL must be rejected");
            assert!(
                matches!(err, ImageFetchError::Policy(_)),
                "expected Policy error for {blocked_url}, got {err:?}"
            );
            assert_eq!(err.safe_degrade_reason(), "blocked_by_ssrf_policy");
        }

        // Mixed public + private DNS must fail closed.
        let mixed = ImageFetcher::new().with_dns_resolver(Arc::new(StaticDns(vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 443),
        ])));
        let err = mixed
            .fetch("https://cdn.example.com/photo.png", MAX_INLINE_IMAGE_BYTES)
            .await
            .expect_err("mixed DNS must fail closed");
        assert!(matches!(
            err,
            ImageFetchError::Policy(NetPolicyError::NonPublicIpBlocked { .. })
        ));
    }

    #[tokio::test]
    async fn fetches_bounded_image_and_rejects_oversized_or_non_image_streams() {
        let png_bytes: Vec<u8> = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3, 4];
        let png_clone = png_bytes.clone();

        let app = Router::new()
            .route(
                "/ok.png",
                get(move || {
                    let body = png_clone.clone();
                    async move { ([(header::CONTENT_TYPE, "image/png")], body) }
                }),
            )
            .route(
                "/oversized.bin",
                get(|| async {
                    let huge = vec![0xAB_u8; MAX_INLINE_IMAGE_BYTES.saturating_add(64)];
                    ([(header::CONTENT_TYPE, "image/jpeg")], huge)
                }),
            )
            .route(
                "/not-image.html",
                get(|| async { ([(header::CONTENT_TYPE, "text/html")], "<h1>hi</h1>") }),
            )
            .route(
                "/redirect-imds",
                get(|| async {
                    (
                        StatusCode::FOUND,
                        [(header::LOCATION, "http://169.254.169.254/latest")],
                    )
                        .into_response()
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let server = tokio::spawn(async move {
            drop(axum::serve(listener, app).await);
        });

        let fetcher = ImageFetcher::new().with_allow_loopback_for_test();

        let ok_img = fetcher
            .fetch(&format!("http://{addr}/ok.png"), MAX_INLINE_IMAGE_BYTES)
            .await
            .expect("valid png");
        assert_eq!(ok_img.mime_type(), "image/png");
        assert_eq!(ok_img.bytes(), png_bytes.as_slice());

        let too_big = fetcher
            .fetch(
                &format!("http://{addr}/oversized.bin"),
                MAX_INLINE_IMAGE_BYTES,
            )
            .await
            .expect_err("oversized stream must be aborted");
        assert!(matches!(too_big, ImageFetchError::TooLarge { .. }));
        assert_eq!(too_big.safe_degrade_reason(), "exceeds_5mib_limit");

        let bad_mime = fetcher
            .fetch(
                &format!("http://{addr}/not-image.html"),
                MAX_INLINE_IMAGE_BYTES,
            )
            .await
            .expect_err("non-image MIME must be rejected");
        assert!(matches!(bad_mime, ImageFetchError::InvalidContent(_)));
        assert_eq!(bad_mime.safe_degrade_reason(), "unsupported_image_mime");

        let redir_imds = fetcher
            .fetch(
                &format!("http://{addr}/redirect-imds"),
                MAX_INLINE_IMAGE_BYTES,
            )
            .await
            .expect_err("redirect to IMDS must be blocked");
        assert!(matches!(
            redir_imds,
            ImageFetchError::Policy(NetPolicyError::NonPublicIpBlocked { .. })
        ));

        server.abort();
    }
}

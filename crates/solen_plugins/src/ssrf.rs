//! SSRF-hardened outbound HTTP client with pre-connect DNS resolution, all-IP CIDR filtering,
//! DNS-rebinding pinning, manual hop-by-hop redirect validation, and bounded response streaming.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use aster_forge_http::{
    HttpClient, HttpClientBuildError, HttpTransportError, HttpTransportKind, ResponseBodyError,
    read_reqwest_body_limited,
};
use http::header::{
    AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, COOKIE, LOCATION, PROXY_AUTHORIZATION,
};
use http::{HeaderMap, Method, StatusCode};
use solen_core::error::SolenError;
use solen_core::net_policy::{
    NetPolicyError, validate_http_scheme, validate_no_embedded_credentials,
    validate_public_ip as core_validate_public_ip, validate_redirect_transition,
};
use solen_core::ports::{BoxFuture, CancelTokenPort};
use thiserror::Error;
use url::{Host, Url};

/// Maximum redirect hops followed manually with full SSRF re-validation per hop.
pub const DEFAULT_MAX_REDIRECTS: usize = 5;
/// Default raw response body byte cap (`512 KiB`) when reading buffered HTTP responses.
pub const DEFAULT_MAX_HTTP_BODY_BYTES: usize = 512 * 1024;
/// Default connect timeout for SSRF-guarded HTTP calls.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default total request timeout for SSRF-guarded HTTP calls.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Errors returned by [`SsrfSafeHttpClient`].
#[derive(Debug, Error)]
pub enum SsrfError {
    /// Target URL failed syntax validation or lacked a valid host.
    #[error("invalid URL: {detail}")]
    InvalidUrl {
        /// Safe validation reason.
        detail: String,
    },
    /// URL scheme is not `http` or `https`.
    #[error("disallowed URL scheme '{scheme}'")]
    DisallowedScheme {
        /// Rejected scheme.
        scheme: String,
    },
    /// Redirect attempted an unsafe protocol downgrade (`https` -> `http`).
    #[error("redirect protocol downgrade from https to http is forbidden")]
    DowngradeRedirectBlocked,
    /// URL contained embedded userinfo (`user:pass@host`), rejected Fail-Closed.
    #[error("embedded credentials in URL are forbidden")]
    EmbeddedCredentialsForbidden,
    /// Resolved or literal IP address falls inside a non-public/reserved CIDR range.
    #[error("target IP address {ip} is blocked by SSRF policy")]
    NonPublicIpBlocked {
        /// Blocked IP address.
        ip: IpAddr,
    },
    /// DNS lookup failed before connection.
    #[error("DNS resolution failed: {detail}")]
    DnsResolutionFailed {
        /// Safe DNS error detail.
        detail: String,
    },
    /// DNS lookup returned zero addresses.
    #[error("DNS resolution returned no addresses")]
    EmptyDnsResolution,
    /// Redirect count exceeded configured maximum.
    #[error("redirect hop limit ({max}) exceeded")]
    TooManyRedirects {
        /// Maximum allowed redirect hops.
        max: usize,
    },
    /// Redirect response lacked a valid `Location` header.
    #[error("redirect response missing or invalid Location header")]
    InvalidRedirectLocation,
    /// Pinned `aster_forge_http` client build failed.
    #[error("failed to construct pinned HTTP client: {0}")]
    HttpClientBuild(#[from] HttpClientBuildError),
    /// Network or HTTP transport failure.
    #[error("HTTP transport failed: {0}")]
    Transport(#[from] HttpTransportError),
    /// Response body exceeded byte ceiling.
    #[error("response body exceeded {limit} bytes")]
    BodyTooLarge {
        /// Enforced byte limit.
        limit: usize,
    },
    /// Request was cancelled before completion.
    #[error("HTTP request cancelled")]
    Cancelled,
}

impl SsrfError {
    /// Maps an [`SsrfError`] into Solen's five-class [`SolenError`] without leaking sensitive data.
    #[must_use]
    pub fn into_solen_error(self, component: &'static str) -> SolenError {
        match self {
            Self::DisallowedScheme { .. }
            | Self::DowngradeRedirectBlocked
            | Self::EmbeddedCredentialsForbidden
            | Self::NonPublicIpBlocked { .. } => SolenError::PolicyDenied {
                component,
                reason: "ssrf_blocked",
            },
            Self::Cancelled => SolenError::Cancelled { component },
            Self::DnsResolutionFailed { detail } => SolenError::Transient { component, detail },
            Self::Transport(err) if err.kind() == HttpTransportKind::Timeout => {
                SolenError::Timeout {
                    component: "ssrf_http",
                }
            }
            Self::Transport(err) => SolenError::Transient {
                component,
                detail: format!("http transport error ({:?})", err.kind()),
            },
            Self::InvalidUrl { detail } => SolenError::Permanent { component, detail },
            Self::EmptyDnsResolution => SolenError::Transient {
                component,
                detail: "dns returned zero addresses".to_owned(),
            },
            Self::TooManyRedirects { max } => SolenError::Permanent {
                component,
                detail: format!("exceeded max redirects ({max})"),
            },
            Self::InvalidRedirectLocation => SolenError::Permanent {
                component,
                detail: "invalid redirect location".to_owned(),
            },
            Self::BodyTooLarge { limit } => SolenError::Permanent {
                component,
                detail: format!("response body exceeded {limit} bytes"),
            },
            Self::HttpClientBuild(err) => SolenError::Internal {
                component,
                detail: format!("http client build failed: {err}"),
            },
        }
    }
}

/// Maps a framed HTTP transport error to `Timeout` on deadline expiry, otherwise `Transient`.
///
/// Used by callers that observe body/SSE chunk errors directly instead of through
/// [`SsrfError::into_solen_error`].
#[must_use]
pub(crate) fn map_http_transport_error(
    component: &'static str,
    transport: &HttpTransportError,
    context: &str,
) -> SolenError {
    if transport.kind() == HttpTransportKind::Timeout {
        SolenError::Timeout { component }
    } else {
        SolenError::Transient {
            component,
            detail: format!("{context}: {transport}"),
        }
    }
}

/// Validates that an [`IpAddr`] is globally routable public unicast (Fail-Closed).
///
/// Delegates to the shared Layer 0 [`solen_core::net_policy::validate_public_ip`] rule set.
///
/// # Errors
/// Returns [`SsrfError::NonPublicIpBlocked`] if the IP is non-public.
pub fn validate_public_ip(ip: IpAddr) -> Result<(), SsrfError> {
    core_validate_public_ip(ip).map_err(map_net_policy_err)
}

fn map_net_policy_err(err: NetPolicyError) -> SsrfError {
    match err {
        NetPolicyError::InvalidUrl { detail } => SsrfError::InvalidUrl { detail },
        NetPolicyError::DisallowedScheme { scheme } => SsrfError::DisallowedScheme { scheme },
        NetPolicyError::DowngradeRedirectBlocked => SsrfError::DowngradeRedirectBlocked,
        NetPolicyError::EmbeddedCredentialsForbidden => SsrfError::EmbeddedCredentialsForbidden,
        NetPolicyError::NonPublicIpBlocked { ip } => SsrfError::NonPublicIpBlocked { ip },
    }
}

/// Injectable async DNS resolver so SSRF tests can deterministically validate multi-IP resolution.
pub trait DnsResolver: Send + Sync {
    /// Resolves `(host, port)` into socket addresses prior to HTTP connection.
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, Result<Vec<SocketAddr>, SsrfError>>;
}

/// Default production DNS resolver backed by Tokio's OS resolver.
#[derive(Debug, Default)]
pub struct TokioDnsResolver;

impl DnsResolver for TokioDnsResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, Result<Vec<SocketAddr>, SsrfError>> {
        Box::pin(async move {
            let iter = tokio::net::lookup_host((host, port)).await.map_err(|err| {
                SsrfError::DnsResolutionFailed {
                    detail: format!("lookup failed ({})", err.kind()),
                }
            })?;
            Ok(iter.collect())
        })
    }
}

/// Outbound HTTP request submitted to [`SsrfSafeHttpClient`].
#[derive(Debug, Clone)]
pub struct SsrfRequest {
    /// HTTP method.
    pub method: Method,
    /// Target URL string (must be `http://` or `https://`).
    pub url: String,
    /// Request headers (sensitive headers are stripped automatically on cross-origin redirects).
    pub headers: HeaderMap,
    /// Optional request body bytes.
    pub body: Option<Vec<u8>>,
    /// Per-request whole-exchange timeout.
    pub timeout: Duration,
}

impl SsrfRequest {
    /// Creates a GET request with default timeout and empty headers.
    #[must_use]
    pub fn get(url: impl Into<String>) -> Self {
        Self {
            method: Method::GET,
            url: url.into(),
            headers: HeaderMap::new(),
            body: None,
            timeout: DEFAULT_REQUEST_TIMEOUT,
        }
    }

    /// Creates a POST request with JSON/body bytes and default timeout.
    #[must_use]
    pub fn post(url: impl Into<String>, body: Vec<u8>) -> Self {
        Self {
            method: Method::POST,
            url: url.into(),
            headers: HeaderMap::new(),
            body: Some(body),
            timeout: DEFAULT_REQUEST_TIMEOUT,
        }
    }
}

/// Buffered HTTP response returned by [`SsrfSafeHttpClient::send_buffered`].
#[derive(Debug, Clone)]
pub struct SsrfResponse {
    /// Final HTTP status code.
    pub status: StatusCode,
    /// Final response headers.
    pub headers: HeaderMap,
    /// Final resolved URL after any validated redirects.
    pub final_url: String,
    /// Bounded response body bytes.
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoopbackPolicy {
    Deny,
    #[cfg(test)]
    AllowForTest,
}

/// Shared SSRF-guarded HTTP client used by Streamable HTTP MCP, `websearch`, and `fetch_doc`.
#[derive(Clone)]
pub struct SsrfSafeHttpClient {
    dns: Arc<dyn DnsResolver>,
    connect_timeout: Duration,
    max_redirects: usize,
    user_agent: String,
    loopback_policy: LoopbackPolicy,
}

impl std::fmt::Debug for SsrfSafeHttpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsrfSafeHttpClient")
            .field("connect_timeout", &self.connect_timeout)
            .field("max_redirects", &self.max_redirects)
            .finish_non_exhaustive()
    }
}

impl Default for SsrfSafeHttpClient {
    fn default() -> Self {
        Self::new()
    }
}

impl SsrfSafeHttpClient {
    /// Creates a production SSRF-hardened client that strictly blocks all non-public IPs.
    #[must_use]
    pub fn new() -> Self {
        Self {
            dns: Arc::new(TokioDnsResolver),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            user_agent: concat!("solen/", env!("CARGO_PKG_VERSION")).to_owned(),
            loopback_policy: LoopbackPolicy::Deny,
        }
    }

    /// Overrides the DNS resolver (useful for deterministic DNS-pinning tests).
    #[must_use]
    pub fn with_dns_resolver(mut self, resolver: Arc<dyn DnsResolver>) -> Self {
        self.dns = resolver;
        self
    }

    /// Configures maximum manual redirect hops (clamped to `0..=5`).
    #[must_use]
    pub fn with_max_redirects(mut self, max_redirects: usize) -> Self {
        self.max_redirects = max_redirects.min(DEFAULT_MAX_REDIRECTS);
        self
    }

    /// Test-only hook permitting loopback (`127.0.0.1` / `::1`) targets against local mock servers.
    /// Compiled strictly under `#[cfg(test)]`; absent from all production builds.
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn with_allow_loopback_for_test(mut self) -> Self {
        self.loopback_policy = LoopbackPolicy::AllowForTest;
        self
    }

    /// Executes an HTTP request with pre-connect DNS pinning and manual hop-by-hop redirect checks,
    /// returning the live streaming [`reqwest::Response`] once a non-redirect response arrives.
    ///
    /// # Errors
    /// Returns [`SsrfError`] on blocked IP/scheme/downgrade, DNS error, redirect overflow, timeout, or cancel.
    pub async fn send_streaming(
        &self,
        request: SsrfRequest,
        cancel: Option<&dyn CancelTokenPort>,
    ) -> Result<(reqwest::Response, Url), SsrfError> {
        let mut current_url = parse_and_validate_url(&request.url)?;
        let mut method = request.method;
        let mut headers = request.headers;
        let mut body = request.body;
        let timeout = request.timeout;

        for hop in 0..=self.max_redirects {
            check_cancelled(cancel)?;
            let pinned_client = self
                .build_pinned_client(&current_url, timeout, cancel)
                .await?;

            let mut req_builder = pinned_client
                .request(method.clone(), current_url.as_str())
                .timeout(timeout)
                .headers(headers.clone());
            if let Some(payload) = &body {
                req_builder = req_builder.body(payload.clone());
            }

            let response = race_cancel(cancel, async {
                req_builder
                    .send()
                    .await
                    .map_err(|err| SsrfError::Transport(HttpTransportError::from(err)))
            })
            .await?;

            let status = response.status();
            if is_redirect_status(status) {
                if hop >= self.max_redirects {
                    return Err(SsrfError::TooManyRedirects {
                        max: self.max_redirects,
                    });
                }
                let next_url = resolve_redirect_url(&current_url, response.headers())?;
                if !same_origin(&current_url, &next_url) {
                    strip_sensitive_headers(&mut headers);
                }
                if matches!(
                    status,
                    StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND | StatusCode::SEE_OTHER
                ) && method != Method::GET
                    && method != Method::HEAD
                {
                    method = Method::GET;
                    body = None;
                    headers.remove(CONTENT_TYPE);
                    headers.remove(CONTENT_LENGTH);
                }
                current_url = next_url;
                continue;
            }
            return Ok((response, current_url));
        }

        Err(SsrfError::TooManyRedirects {
            max: self.max_redirects,
        })
    }

    /// Executes an SSRF-guarded HTTP request and buffers the response body up to `max_body_bytes`.
    ///
    /// # Errors
    /// Returns [`SsrfError`] if validation, transport, cancellation, or the byte ceiling fails.
    pub async fn send_buffered(
        &self,
        request: SsrfRequest,
        max_body_bytes: usize,
        cancel: Option<&dyn CancelTokenPort>,
    ) -> Result<SsrfResponse, SsrfError> {
        let (response, final_url) = self.send_streaming(request, cancel).await?;
        let status = response.status();
        let headers = response.headers().clone();
        let body = race_cancel(cancel, async {
            read_reqwest_body_limited(response, max_body_bytes)
                .await
                .map_err(|err| match err {
                    ResponseBodyError::TooLarge { limit } => SsrfError::BodyTooLarge { limit },
                    ResponseBodyError::Read(transport) => SsrfError::Transport(transport),
                })
        })
        .await?;
        Ok(SsrfResponse {
            status,
            headers,
            final_url: final_url.into(),
            body,
        })
    }

    async fn build_pinned_client(
        &self,
        url: &Url,
        timeout: Duration,
        cancel: Option<&dyn CancelTokenPort>,
    ) -> Result<HttpClient, SsrfError> {
        let port = url
            .port_or_known_default()
            .ok_or_else(|| SsrfError::InvalidUrl {
                detail: "unable to determine target port".to_owned(),
            })?;
        let mut builder = HttpClient::builder()
            .user_agent(self.user_agent.clone())
            .connect_timeout(self.connect_timeout)
            .read_timeout(timeout)
            .timeout(timeout)
            .no_proxy();

        match url.host() {
            Some(Host::Ipv4(v4)) => {
                self.validate_ip(IpAddr::V4(v4))?;
            }
            Some(Host::Ipv6(v6)) => {
                self.validate_ip(IpAddr::V6(v6))?;
            }
            Some(Host::Domain(domain)) => {
                let addrs = race_cancel(cancel, self.dns.resolve(domain, port)).await?;
                if addrs.is_empty() {
                    return Err(SsrfError::EmptyDnsResolution);
                }
                // Fail-Closed: EVERY resolved IP must pass public CIDR validation before pinning.
                for addr in &addrs {
                    self.validate_ip(addr.ip())?;
                }
                // Pin validated addresses directly so reqwest never re-resolves DNS (blocks DNS rebinding)
                // while preserving the original domain in Host header and TLS SNI.
                builder = builder.resolve_to_addrs(domain, &addrs);
            }
            None => {
                return Err(SsrfError::InvalidUrl {
                    detail: "URL missing host".to_owned(),
                });
            }
        }
        builder.build().map_err(SsrfError::HttpClientBuild)
    }

    fn validate_ip(&self, ip: IpAddr) -> Result<(), SsrfError> {
        match self.loopback_policy {
            LoopbackPolicy::Deny => validate_public_ip(ip),
            #[cfg(test)]
            LoopbackPolicy::AllowForTest => {
                if ip.is_loopback() {
                    Ok(())
                } else {
                    validate_public_ip(ip)
                }
            }
        }
    }
}

fn parse_and_validate_url(raw: &str) -> Result<Url, SsrfError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SsrfError::InvalidUrl {
            detail: "URL must not be empty".to_owned(),
        });
    }
    let parsed = Url::parse(trimmed).map_err(|parse_err| SsrfError::InvalidUrl {
        detail: format!("malformed URL: {parse_err}"),
    })?;
    validate_http_scheme(parsed.scheme()).map_err(map_net_policy_err)?;
    validate_no_embedded_credentials(parsed.username(), parsed.password())
        .map_err(map_net_policy_err)?;
    if parsed.host().is_none() {
        return Err(SsrfError::InvalidUrl {
            detail: "URL missing host".to_owned(),
        });
    }
    Ok(parsed)
}

const fn is_redirect_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

fn resolve_redirect_url(current: &Url, headers: &HeaderMap) -> Result<Url, SsrfError> {
    let raw_loc = headers
        .get(LOCATION)
        .and_then(|v| v.to_str().ok())
        .ok_or(SsrfError::InvalidRedirectLocation)?;
    let next = current
        .join(raw_loc)
        .map_err(|_join_err| SsrfError::InvalidRedirectLocation)?;
    validate_redirect_transition(current.scheme(), next.scheme()).map_err(map_net_policy_err)?;
    validate_no_embedded_credentials(next.username(), next.password())
        .map_err(map_net_policy_err)?;
    Ok(next)
}

fn same_origin(left: &Url, right: &Url) -> bool {
    left.scheme() == right.scheme()
        && left.host_str() == right.host_str()
        && left.port_or_known_default() == right.port_or_known_default()
}

fn strip_sensitive_headers(headers: &mut HeaderMap) {
    headers.remove(AUTHORIZATION);
    headers.remove(COOKIE);
    headers.remove(PROXY_AUTHORIZATION);
}

fn check_cancelled(cancel: Option<&dyn CancelTokenPort>) -> Result<(), SsrfError> {
    if cancel.is_some_and(CancelTokenPort::is_cancelled) {
        Err(SsrfError::Cancelled)
    } else {
        Ok(())
    }
}

async fn race_cancel<T, F>(cancel: Option<&dyn CancelTokenPort>, fut: F) -> Result<T, SsrfError>
where
    F: std::future::Future<Output = Result<T, SsrfError>>,
{
    if let Some(tok) = cancel {
        tokio::select! {
            biased;
            () = tok.cancelled() => Err(SsrfError::Cancelled),
            res = fut => res,
        }
    } else {
        fut.await
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::{Arc, Mutex};

    use axum::Router;
    use axum::extract::State;
    use axum::http::{HeaderMap, HeaderValue, StatusCode};
    use axum::response::Response;
    use axum::routing::get;
    use tokio::net::TcpListener;

    use super::{DnsResolver, SsrfError, SsrfRequest, SsrfSafeHttpClient, validate_public_ip};
    use solen_core::ports::BoxFuture;

    struct StaticDns(Vec<SocketAddr>);

    impl DnsResolver for StaticDns {
        fn resolve<'a>(
            &'a self,
            _host: &'a str,
            _port: u16,
        ) -> BoxFuture<'a, Result<Vec<SocketAddr>, SsrfError>> {
            let addrs = self.0.clone();
            Box::pin(async move { Ok(addrs) })
        }
    }

    #[test]
    fn blocks_comprehensive_ipv4_and_ipv6_non_public_cidr_matrix() {
        let blocked_ips = [
            // IPv4 unspecified, private, CGNAT, loopback, cloud IMDS, multicast, reserved
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::new(0, 1, 2, 3)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(100, 127, 255, 254)),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(127, 255, 255, 254)),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(172, 31, 255, 254)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(240, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::BROADCAST),
            // IPv6 unspecified, loopback, ULA, link-local, multicast, NAT64, IPv4-mapped private
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6("fc00::1".parse().expect("fc00")),
            IpAddr::V6("fd12:3456:789a::1".parse().expect("fd00")),
            IpAddr::V6("fe80::1".parse().expect("fe80")),
            IpAddr::V6("ff02::1".parse().expect("ff02")),
            IpAddr::V6("::ffff:127.0.0.1".parse().expect("v4-mapped loopback")),
            IpAddr::V6("::ffff:169.254.169.254".parse().expect("v4-mapped imds")),
            IpAddr::V6("::ffff:10.0.0.1".parse().expect("v4-mapped rfc1918")),
            IpAddr::V6("64:ff9b::127.0.0.1".parse().expect("nat64")),
        ];
        for ip in blocked_ips {
            assert!(
                matches!(
                    validate_public_ip(ip),
                    Err(SsrfError::NonPublicIpBlocked { .. })
                ),
                "expected {ip} to be blocked"
            );
        }

        let public_ips = [
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V6("2606:4700:4700::1111".parse().expect("public v6")),
            IpAddr::V6("::ffff:93.184.216.34".parse().expect("v4-mapped public")),
        ];
        for ip in public_ips {
            assert!(
                validate_public_ip(ip).is_ok(),
                "expected public IP {ip} to be allowed"
            );
        }
    }

    #[tokio::test]
    async fn blocks_dns_returning_mixed_public_and_private_ips_and_disallowed_schemes() {
        // If DNS returns both a public IP and a private IP, ALL-IP validation must fail closed.
        let mixed_dns = Arc::new(StaticDns(vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)), 443),
        ]));
        let client = SsrfSafeHttpClient::new().with_dns_resolver(mixed_dns);
        let err = client
            .send_buffered(
                SsrfRequest::get("https://dual-homed.example.com/"),
                4096,
                None,
            )
            .await
            .expect_err("mixed public+private DNS must be blocked");
        assert!(matches!(err, SsrfError::NonPublicIpBlocked { .. }));

        // Production client blocks loopback literal directly.
        let loopback_err = SsrfSafeHttpClient::new()
            .send_buffered(SsrfRequest::get("http://127.0.0.1:80/secret"), 4096, None)
            .await
            .expect_err("loopback blocked in production");
        assert!(matches!(loopback_err, SsrfError::NonPublicIpBlocked { .. }));

        // Non-http(s) scheme and embedded credentials rejected.
        let file_err = SsrfSafeHttpClient::new()
            .send_buffered(SsrfRequest::get("file:///etc/passwd"), 4096, None)
            .await
            .expect_err("file scheme rejected");
        assert!(matches!(file_err, SsrfError::DisallowedScheme { .. }));

        let cred_err = SsrfSafeHttpClient::new()
            .send_buffered(
                SsrfRequest::get("https://user:pass@example.com/"),
                4096,
                None,
            )
            .await
            .expect_err("embedded creds rejected");
        assert!(matches!(cred_err, SsrfError::EmbeddedCredentialsForbidden));
    }

    #[derive(Default)]
    struct HeaderCapture {
        seen_auth: Mutex<Option<String>>,
        seen_cookie: Mutex<Option<String>>,
    }

    async fn spawn_redirect_pair() -> (
        SocketAddr,
        Arc<HeaderCapture>,
        tokio::task::JoinHandle<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let capture = Arc::new(HeaderCapture::default());
        let target_app = Router::new()
            .route(
                "/dest",
                get(
                    |State(cap): State<Arc<HeaderCapture>>, headers: HeaderMap| async move {
                        *cap.seen_auth.lock().expect("lock") = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        *cap.seen_cookie.lock().expect("lock") = headers
                            .get("cookie")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        "arrived"
                    },
                ),
            )
            .with_state(Arc::clone(&capture));
        let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
        let target_addr = target_listener.local_addr().expect("target addr");
        let target_task = tokio::spawn(async move {
            drop(axum::serve(target_listener, target_app).await);
        });

        let redirect_to = format!("http://{target_addr}/dest");
        let origin_app = Router::new()
            .route(
                "/start",
                get(move || {
                    let loc = redirect_to.clone();
                    async move {
                        Response::builder()
                            .status(StatusCode::FOUND)
                            .header("location", loc)
                            .body(axum::body::Body::empty())
                            .expect("redirect")
                    }
                }),
            )
            .route(
                "/to-file",
                get(|| async {
                    Response::builder()
                        .status(StatusCode::FOUND)
                        .header("location", "file:///etc/passwd")
                        .body(axum::body::Body::empty())
                        .expect("file redirect")
                }),
            );
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
        let origin_addr = origin_listener.local_addr().expect("origin addr");
        let origin_task = tokio::spawn(async move {
            drop(axum::serve(origin_listener, origin_app).await);
        });
        (origin_addr, capture, origin_task, target_task)
    }

    #[tokio::test]
    async fn cross_origin_redirect_strips_auth_and_cookie_headers_and_blocks_scheme_downgrade() {
        let (origin_addr, target_capture, origin_task, target_task) = spawn_redirect_pair().await;

        let client = SsrfSafeHttpClient::new().with_allow_loopback_for_test();
        let mut req = SsrfRequest::get(format!("http://{origin_addr}/start"));
        req.headers.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer sk-synthetic-redirect-secret"),
        );
        req.headers.insert(
            http::header::COOKIE,
            HeaderValue::from_static("session=synthetic-cookie"),
        );
        let resp = client
            .send_buffered(req, 4096, None)
            .await
            .expect("cross-origin redirect succeeds");
        assert_eq!(resp.status, StatusCode::OK);
        assert_eq!(resp.body, b"arrived");
        assert!(target_capture.seen_auth.lock().expect("lock").is_none());
        assert!(target_capture.seen_cookie.lock().expect("lock").is_none());

        let bad_scheme = client
            .send_buffered(
                SsrfRequest::get(format!("http://{origin_addr}/to-file")),
                4096,
                None,
            )
            .await
            .expect_err("redirect to file:// must fail");
        assert!(matches!(bad_scheme, SsrfError::DisallowedScheme { .. }));

        let https_url = url::Url::parse("https://secure.example.com/a").expect("https");
        let mut down_headers = HeaderMap::new();
        down_headers.insert(
            http::header::LOCATION,
            HeaderValue::from_static("http://secure.example.com/b"),
        );
        let down_err = super::resolve_redirect_url(&https_url, &down_headers)
            .expect_err("https -> http downgrade must be blocked");
        assert!(matches!(down_err, SsrfError::DowngradeRedirectBlocked));

        origin_task.abort();
        target_task.abort();
    }

    #[tokio::test]
    async fn http_transport_timeout_maps_to_timeout_instead_of_transient() {
        use std::time::Duration;

        use aster_forge_http::HttpTransportKind;
        use solen_core::error::{ErrorKind, SolenError};

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind stall");
        let addr = listener.local_addr().expect("stall addr");
        let stall = tokio::spawn(async move {
            let (_socket, _peer) = listener.accept().await.expect("accept stalled client");
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let client = SsrfSafeHttpClient::new().with_allow_loopback_for_test();
        let mut req = SsrfRequest::get(format!("http://{addr}/stall"));
        req.timeout = Duration::from_millis(200);
        let err = client
            .send_streaming(req, None)
            .await
            .expect_err("stalled loopback response must time out");
        let SsrfError::Transport(transport) = &err else {
            panic!("expected transport timeout, got {err:?}");
        };
        assert_eq!(transport.kind(), HttpTransportKind::Timeout);
        let mapped = err.into_solen_error("mcp_http");
        assert_eq!(mapped.kind(), ErrorKind::Timeout);
        assert!(matches!(
            mapped,
            SolenError::Timeout {
                component: "ssrf_http"
            }
        ));
        stall.abort();
    }
}

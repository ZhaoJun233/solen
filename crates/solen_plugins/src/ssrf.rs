//! SSRF-hardened outbound HTTP client with pre-connect DNS resolution, all-IP CIDR filtering,
//! DNS-rebinding pinning, manual hop-by-hop redirect validation, and bounded response streaming.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use aster_forge_http::{
    HttpClient, HttpClientBuildError, HttpTransportError, HttpTransportKind, ResponseBodyError,
    read_reqwest_body_limited,
};
use http::header::{ACCEPT, CONTENT_LENGTH, CONTENT_TYPE, LOCATION, USER_AGENT};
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
    /// Maps an [`SsrfError`] into Solen's six-class [`SolenError`] without leaking sensitive data.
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

/// One already SSRF-validated HTTP hop observed by a test-only transport double.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[derive(Debug, Clone)]
pub struct SsrfTestHop {
    /// HTTP method for this hop.
    pub method: Method,
    /// Validated target URL for this hop.
    pub url: Url,
    /// Headers that would be sent on this hop (cross-origin secrets already stripped).
    pub headers: HeaderMap,
    /// Optional request body bytes.
    pub body: Option<Vec<u8>>,
}

/// Scripted reply returned by a test-only transport double.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[derive(Debug, Clone)]
pub struct SsrfTestHopReply {
    /// HTTP status code.
    pub status: StatusCode,
    /// Response headers.
    pub headers: HeaderMap,
    /// Complete response body bytes.
    pub body: Vec<u8>,
}

/// Test-only hop transport double installed via [`SsrfSafeHttpClient::with_test_transport`].
///
/// The client validates scheme, credentials, DNS, and every resolved IP before invoking this
/// transport, so a double can script replies without ever relaxing SSRF policy or touching the
/// network. Compiled only under `cfg(test)` or the default-off `test-support` feature; absent
/// from every release build.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub trait TestHttpTransport: Send + Sync {
    /// Returns whether this transport handles the already-validated target URL.
    ///
    /// Defaults to `true`; routed doubles return `false` for unmatched origins so the real
    /// transport path runs unchanged.
    fn handles(&self, _url: &Url) -> bool {
        true
    }
    /// Returns the scripted reply for one already validated hop.
    fn send_hop(&self, hop: SsrfTestHop) -> BoxFuture<'_, Result<SsrfTestHopReply, SsrfError>>;
}

enum HopResponse {
    Real(reqwest::Response),
    #[cfg(any(test, feature = "test-support"))]
    Synthetic {
        status: StatusCode,
        headers: HeaderMap,
        body: Option<Vec<u8>>,
    },
}

impl HopResponse {
    fn status(&self) -> StatusCode {
        match self {
            Self::Real(response) => response.status(),
            #[cfg(any(test, feature = "test-support"))]
            Self::Synthetic { status, .. } => *status,
        }
    }

    fn headers(&self) -> &HeaderMap {
        match self {
            Self::Real(response) => response.headers(),
            #[cfg(any(test, feature = "test-support"))]
            Self::Synthetic { headers, .. } => headers,
        }
    }
}

/// Unified streaming response returned by the internal MCP HTTP exchange path.
pub(crate) struct SsrfStreamingResponse {
    inner: HopResponse,
}

impl SsrfStreamingResponse {
    pub(crate) fn status(&self) -> StatusCode {
        self.inner.status()
    }

    pub(crate) fn headers(&self) -> &HeaderMap {
        self.inner.headers()
    }

    pub(crate) async fn chunk(&mut self) -> Result<Option<Vec<u8>>, SsrfError> {
        match &mut self.inner {
            HopResponse::Real(response) => {
                let chunk = response
                    .chunk()
                    .await
                    .map_err(|err| SsrfError::Transport(HttpTransportError::from(err)))?;
                #[cfg(test)]
                if let Some(bytes) = &chunk {
                    crate::mcp_http_timeout_tests::observe_body(bytes);
                }
                Ok(chunk.map(|bytes| bytes.to_vec()))
            }
            #[cfg(any(test, feature = "test-support"))]
            HopResponse::Synthetic { body, .. } => Ok(body.take()),
        }
    }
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
    #[cfg(any(test, feature = "test-support"))]
    test_transport: Option<Arc<dyn TestHttpTransport>>,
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
            // `test-support` (dev-dependencies only) attaches the origin-routed test transport;
            // origins without a registered route fall through to the real transport path.
            #[cfg(feature = "test-support")]
            test_transport: Some(crate::test_support::router()),
            #[cfg(all(test, not(feature = "test-support")))]
            test_transport: None,
        }
    }

    /// Installs a deterministic in-memory hop transport for offline SSRF/redirect/E2E tests.
    ///
    /// Every hop still runs full URL, DNS, and all-IP CIDR validation before this transport is
    /// called; production code never installs one and no config/env switch exposes it.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    #[must_use]
    pub fn with_test_transport(mut self, transport: Arc<dyn TestHttpTransport>) -> Self {
        self.test_transport = Some(transport);
        self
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
        match self.send_response(request, cancel).await? {
            (HopResponse::Real(response), final_url) => Ok((response, final_url)),
            #[cfg(any(test, feature = "test-support"))]
            (HopResponse::Synthetic { .. }, _) => Err(SsrfError::InvalidUrl {
                detail: "test transport cannot produce a streaming reqwest response".to_owned(),
            }),
        }
    }

    /// Executes the validated hop loop and returns a transport-agnostic streaming response.
    pub(crate) async fn send_streaming_response(
        &self,
        request: SsrfRequest,
        cancel: Option<&dyn CancelTokenPort>,
    ) -> Result<SsrfStreamingResponse, SsrfError> {
        let (inner, _final_url) = self.send_response(request, cancel).await?;
        Ok(SsrfStreamingResponse { inner })
    }

    async fn send_response(
        &self,
        request: SsrfRequest,
        cancel: Option<&dyn CancelTokenPort>,
    ) -> Result<(HopResponse, Url), SsrfError> {
        let mut current_url = parse_and_validate_url(&request.url)?;
        let mut method = request.method;
        let mut headers = request.headers;
        let mut body = request.body;
        let timeout = request.timeout;

        for hop in 0..=self.max_redirects {
            check_cancelled(cancel)?;
            let response = self
                .execute_hop(
                    &current_url,
                    &method,
                    &headers,
                    body.as_deref(),
                    timeout,
                    cancel,
                )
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

    async fn execute_hop(
        &self,
        url: &Url,
        method: &Method,
        headers: &HeaderMap,
        body: Option<&[u8]>,
        timeout: Duration,
        cancel: Option<&dyn CancelTokenPort>,
    ) -> Result<HopResponse, SsrfError> {
        // Validate scheme/credentials/DNS/all-IP CIDR and pin addresses before any transport call.
        let pinned_client = self.build_pinned_client(url, timeout, cancel).await?;
        #[cfg(any(test, feature = "test-support"))]
        if let Some(transport) = self.test_transport.as_ref().filter(|t| t.handles(url)) {
            let hop = SsrfTestHop {
                method: method.clone(),
                url: url.clone(),
                headers: headers.clone(),
                body: body.map(<[u8]>::to_vec),
            };
            let reply = race_cancel(cancel, transport.send_hop(hop)).await?;
            return Ok(HopResponse::Synthetic {
                status: reply.status,
                headers: reply.headers,
                body: Some(reply.body),
            });
        }
        let mut req_builder = pinned_client
            .request(method.clone(), url.as_str())
            .timeout(timeout)
            .headers(headers.clone());
        if let Some(payload) = body {
            req_builder = req_builder.body(payload.to_vec());
        }
        let response = race_cancel(cancel, async {
            req_builder
                .send()
                .await
                .map_err(|err| SsrfError::Transport(HttpTransportError::from(err)))
        })
        .await?;
        Ok(HopResponse::Real(response))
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
        let (response, final_url) = self.send_response(request, cancel).await?;
        let status = response.status();
        let headers = response.headers().clone();
        let body = match response {
            HopResponse::Real(response) => {
                race_cancel(cancel, async {
                    read_reqwest_body_limited(response, max_body_bytes)
                        .await
                        .map_err(|err| match err {
                            ResponseBodyError::TooLarge { limit } => {
                                SsrfError::BodyTooLarge { limit }
                            }
                            ResponseBodyError::Read(transport) => SsrfError::Transport(transport),
                        })
                })
                .await?
            }
            #[cfg(any(test, feature = "test-support"))]
            HopResponse::Synthetic { body, .. } => {
                let bytes = body.unwrap_or_default();
                if bytes.len() > max_body_bytes {
                    return Err(SsrfError::BodyTooLarge {
                        limit: max_body_bytes,
                    });
                }
                bytes
            }
        };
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

/// Cross-origin redirects keep only non-sensitive content-negotiation headers.
///
/// `Authorization`, `Cookie`, `Proxy-Authorization`, `Mcp-Session-Id`, and any custom auth header
/// are dropped Fail-Closed: a different scheme/host/port target must never receive credentials
/// or session identifiers.
fn strip_sensitive_headers(headers: &mut HeaderMap) {
    headers.retain(|name, _| *name == ACCEPT || *name == CONTENT_TYPE || *name == USER_AGENT);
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
mod tests;

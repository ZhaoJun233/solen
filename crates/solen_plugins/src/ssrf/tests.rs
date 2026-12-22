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

//! T2 offline SSRF redirect and cross-origin header matrix for GET (`fetch_doc`) and POST
//! (`McpHttpProvider`) using deterministic DNS and an in-memory hop transport double.
//! No production SSRF bypass exists: every hop is validated before the double is invoked.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

#[cfg(feature = "builtin-fetch-doc")]
use aster_forge_utils::time::TimeSource;
#[cfg(feature = "builtin-fetch-doc")]
use chrono::{DateTime, Utc};
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use http::{Method, StatusCode};
use serde_json::{Value, json};
use solen_core::channel::ConversationKey;
use solen_core::config::McpServerConfig;
use solen_core::config::McpTransportConfig;
#[cfg(feature = "builtin-fetch-doc")]
use solen_core::config::ToolsConfig;
use solen_core::error::{ErrorKind, SolenError};
use solen_core::policy::PrincipalRole;
use solen_core::ports::{
    BoxFuture, MAX_TOOL_OUTPUT_BYTES, SecretStore, SecretValue, ToolCallContext, ToolName,
    ToolProvider,
};

#[cfg(feature = "builtin-fetch-doc")]
use crate::builtin::{BuiltinToolDeps, BuiltinToolsProvider};
use crate::mcp_http::McpHttpProvider;
use crate::ssrf::{
    DnsResolver, SsrfError, SsrfRequest, SsrfSafeHttpClient, SsrfTestHop, SsrfTestHopReply,
    TestHttpTransport,
};

const PUBLIC_IPV4: &str = "93.184.216.34";
const PUBLIC_IPV6: &str = "2606:4700:4700::1111";
const ORIGIN: &str = "origin.example.com";

struct MockDns {
    answers: BTreeMap<String, Vec<IpAddr>>,
}

impl MockDns {
    fn matrix() -> Self {
        let public = PUBLIC_IPV4.parse::<IpAddr>().expect("public IPv4");
        let mut answers = BTreeMap::new();
        for host in [
            ORIGIN,
            "other.example.com",
            "downgrade.example.com",
            "public.example.com",
            "mcp.example.com",
        ] {
            answers.insert(host.to_owned(), vec![public]);
        }
        answers.insert(
            "dual.example.com".to_owned(),
            vec![public, "10.0.0.9".parse().expect("private IPv4")],
        );
        answers.insert(
            "dual6.example.com".to_owned(),
            vec![
                PUBLIC_IPV6.parse().expect("public IPv6"),
                "fc00::1".parse().expect("private IPv6"),
            ],
        );
        answers.insert(
            "internal.example.com".to_owned(),
            vec!["10.0.0.9".parse().expect("private IPv4")],
        );
        answers.insert("empty.example.com".to_owned(), Vec::new());
        Self { answers }
    }
}

impl DnsResolver for MockDns {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, Result<Vec<SocketAddr>, SsrfError>> {
        let addrs = self
            .answers
            .get(host)
            .map(|ips| ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect())
            .unwrap_or_default();
        Box::pin(async move { Ok(addrs) })
    }
}

type Responder = dyn Fn(&SsrfTestHop) -> Result<SsrfTestHopReply, SsrfError> + Send + Sync;

struct RecordingTransport {
    seen: Mutex<Vec<SsrfTestHop>>,
    responder: Box<Responder>,
}

impl RecordingTransport {
    fn new(
        responder: impl Fn(&SsrfTestHop) -> Result<SsrfTestHopReply, SsrfError> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            seen: Mutex::new(Vec::new()),
            responder: Box::new(responder),
        })
    }

    fn hops(&self) -> Vec<SsrfTestHop> {
        self.seen.lock().expect("transport lock").clone()
    }

    fn len(&self) -> usize {
        self.seen.lock().expect("transport lock").len()
    }

    fn clear(&self) {
        self.seen.lock().expect("transport lock").clear();
    }
}

impl TestHttpTransport for RecordingTransport {
    fn send_hop(&self, hop: SsrfTestHop) -> BoxFuture<'_, Result<SsrfTestHopReply, SsrfError>> {
        let result = (self.responder)(&hop);
        self.seen.lock().expect("transport lock").push(hop);
        Box::pin(async move { result })
    }
}

fn reply(status: StatusCode, headers: &[(&str, &str)], body: &[u8]) -> SsrfTestHopReply {
    let mut map = HeaderMap::new();
    for (name, value) in headers {
        map.insert(
            HeaderName::from_bytes(name.as_bytes()).expect("header name"),
            HeaderValue::from_str(value).expect("header value"),
        );
    }
    SsrfTestHopReply {
        status,
        headers: map,
        body: body.to_vec(),
    }
}

fn redirect(status: StatusCode, location: &str) -> SsrfTestHopReply {
    reply(status, &[("location", location)], b"")
}

fn json_reply(value: &Value, session: Option<&str>) -> SsrfTestHopReply {
    let body = value.to_string();
    match session {
        Some(sid) => reply(
            StatusCode::OK,
            &[
                ("content-type", "application/json"),
                ("mcp-session-id", sid),
            ],
            body.as_bytes(),
        ),
        None => reply(
            StatusCode::OK,
            &[("content-type", "application/json")],
            body.as_bytes(),
        ),
    }
}

fn parse_rpc(hop: &SsrfTestHop) -> Option<Value> {
    hop.body
        .as_deref()
        .and_then(|bytes| serde_json::from_slice::<Value>(bytes).ok())
}

fn rpc_result(method: &str) -> Value {
    match method {
        "initialize" => json!({"protocolVersion": "2025-03-26"}),
        "tools/list" => json!({
            "tools": [{
                "name": "docs.echo",
                "description": "Echo tool",
                "inputSchema": {"type": "object"}
            }]
        }),
        "tools/call" => json!({"content": [{"type": "text", "text": "echo-ok"}]}),
        _ => json!({}),
    }
}

fn synthetic_client(
    transport: Arc<RecordingTransport>,
    max_redirects: usize,
) -> SsrfSafeHttpClient {
    SsrfSafeHttpClient::new()
        .with_dns_resolver(Arc::new(MockDns::matrix()))
        .with_test_transport(transport)
        .with_max_redirects(max_redirects)
}

fn mcp_cfg(
    id: &str,
    url: &str,
    allowed: &[&str],
    bearer_token_ref: Option<&str>,
) -> McpServerConfig {
    McpServerConfig {
        id: id.to_owned(),
        enabled: true,
        transport: McpTransportConfig::StreamableHttp {
            url: url.to_owned(),
            bearer_token_ref: bearer_token_ref.map(str::to_owned),
            timeout_ms: Some(2_000),
        },
        allowed_tools: allowed
            .iter()
            .map(|name| ToolName::parse(name).expect("tool name"))
            .collect(),
        read_only_tools: allowed
            .iter()
            .map(|name| ToolName::parse(name).expect("tool name"))
            .collect(),
    }
}

fn call_ctx() -> ToolCallContext {
    ToolCallContext {
        authorization: None,
        conversation_key: ConversationKey::parse("local:ssrf-matrix").expect("key"),
        caller_role: PrincipalRole::Owner,
        caller_id: "owner".to_owned(),
        max_output_bytes: MAX_TOOL_OUTPUT_BYTES,
    }
}

async fn mcp_connect_error(url: &str, client: SsrfSafeHttpClient) -> SolenError {
    let cfg = mcp_cfg("ssrf_matrix", url, &["docs.echo"], None);
    McpHttpProvider::connect(&cfg, client, None)
        .await
        .expect_err("MCP HTTP connect must be rejected")
}

fn assert_ssrf_policy_denied(err: &SolenError, expected_component: &str) {
    assert_eq!(
        err.kind(),
        ErrorKind::PolicyDenied,
        "unexpected error: {err:?}"
    );
    let SolenError::PolicyDenied { component, reason } = err else {
        panic!("expected PolicyDenied, got {err:?}");
    };
    assert_eq!(*reason, "ssrf_blocked");
    assert_eq!(*component, expected_component);
}

fn assert_first_hop_only(transport: &RecordingTransport, expected_url: &str) {
    let hops = transport.hops();
    assert_eq!(hops.len(), 1, "exactly one first-hop request is allowed");
    let first = hops.first().expect("first hop");
    assert_eq!(first.url.as_str(), expected_url);
    assert_eq!(first.url.host_str(), Some(ORIGIN));
    let blocked_target_requests = hops
        .iter()
        .filter(|hop| hop.url.as_str() != expected_url)
        .count();
    assert_eq!(blocked_target_requests, 0);
}

#[cfg(feature = "builtin-fetch-doc")]
struct FixedClock(i64);

#[cfg(feature = "builtin-fetch-doc")]
impl TimeSource for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        DateTime::<Utc>::from_timestamp(self.0, 0).expect("timestamp")
    }
}

#[cfg(feature = "builtin-fetch-doc")]
fn fetch_doc_provider(client: SsrfSafeHttpClient) -> BuiltinToolsProvider {
    let mut config = ToolsConfig::default();
    config.builtin.websearch.enabled = false;
    config.builtin.fetch_doc.enabled = true;
    config.builtin.memory_write.enabled = false;
    BuiltinToolsProvider::new(
        config,
        BuiltinToolDeps {
            http: client,
            secret_store: None,
            memory_repo: None,
            #[cfg(feature = "reminders")]
            reminder_store: None,
            time_source: Arc::new(FixedClock(1_000)),
        },
    )
}

#[cfg(feature = "builtin-fetch-doc")]
async fn fetch_doc_error(provider: &BuiltinToolsProvider, url: &str) -> SolenError {
    provider
        .call(&call_ctx(), "fetch_doc", json!({"url": url}))
        .await
        .expect_err("fetch_doc must be rejected")
}

#[tokio::test]
async fn public_origin_request_flows_through_synthetic_transport() {
    let transport = RecordingTransport::new(|hop| {
        if hop.method == Method::POST {
            let Some(req) = parse_rpc(hop) else {
                return Ok(reply(StatusCode::BAD_REQUEST, &[], b""));
            };
            let Some(id) = req.get("id").cloned() else {
                return Ok(reply(StatusCode::OK, &[], b""));
            };
            let method = req.get("method").and_then(Value::as_str).unwrap_or("");
            let payload = json!({"jsonrpc": "2.0", "id": id, "result": rpc_result(method)});
            Ok(json_reply(&payload, Some("sess-10001")))
        } else {
            Ok(reply(
                StatusCode::OK,
                &[("content-type", "text/plain")],
                b"public body",
            ))
        }
    });
    let client = synthetic_client(Arc::clone(&transport), 5);

    #[cfg(feature = "builtin-fetch-doc")]
    {
        let provider = fetch_doc_provider(client.clone());
        let out = provider
            .call(
                &call_ctx(),
                "fetch_doc",
                json!({"url": "https://origin.example.com/page"}),
            )
            .await
            .expect("public fetch_doc succeeds");
        assert_eq!(out.content, "public body");
        let hops = transport.hops();
        assert_eq!(hops.len(), 1);
        assert_eq!(
            hops.first().map(|hop| hop.url.as_str()),
            Some("https://origin.example.com/page")
        );
        transport.clear();
    }

    let cfg = mcp_cfg(
        "positive_mcp",
        "https://origin.example.com/mcp",
        &["docs.echo"],
        None,
    );
    let provider = McpHttpProvider::connect(&cfg, client, None)
        .await
        .expect("public MCP HTTP connect succeeds");
    assert_eq!(provider.list_tools().len(), 1);
    let out = provider
        .call(&call_ctx(), "docs.echo", json!({"v": 1}))
        .await
        .expect("tools/call succeeds");
    assert_eq!(out.content, "echo-ok");
    let hops = transport.hops();
    assert_eq!(hops.len(), 4);
    assert!(hops.iter().all(|hop| hop.url.host_str() == Some(ORIGIN)));
}

#[tokio::test]
async fn direct_private_ipv4_ipv6_targets_fail_closed_before_transport() {
    let blocked_urls = [
        "https://127.0.0.1/mcp",
        "https://10.0.0.1/mcp",
        "https://172.16.0.1/mcp",
        "https://192.168.1.1/mcp",
        "https://169.254.169.254/latest/meta-data",
        "https://0.0.0.0/mcp",
        "https://100.64.0.1/mcp",
        "https://[::1]/mcp",
        "https://[fc00::1]/mcp",
        "https://[fe80::1]/mcp",
        "https://[::ffff:127.0.0.1]/mcp",
        "https://[::ffff:169.254.169.254]/latest/meta-data",
    ];
    let transport = RecordingTransport::new(|_hop| {
        Ok(reply(StatusCode::OK, &[], b"unexpected")) // must never be reached
    });
    let client = synthetic_client(Arc::clone(&transport), 5);
    #[cfg(feature = "builtin-fetch-doc")]
    let fetch_provider = fetch_doc_provider(client.clone());

    for url in blocked_urls {
        transport.clear();
        let err = mcp_connect_error(url, client.clone()).await;
        assert_ssrf_policy_denied(&err, "mcp_http");
        assert_eq!(transport.len(), 0, "blocked target {url} must not be sent");

        #[cfg(feature = "builtin-fetch-doc")]
        {
            let err = fetch_doc_error(&fetch_provider, url).await;
            assert_ssrf_policy_denied(&err, "builtin.fetch_doc");
            assert_eq!(transport.len(), 0, "blocked target {url} must not be sent");
        }
    }
}

#[tokio::test]
async fn mixed_and_empty_dns_resolutions_fail_closed_before_transport() {
    let transport = RecordingTransport::new(|_hop| {
        Ok(reply(StatusCode::OK, &[], b"unexpected")) // must never be reached
    });
    let client = synthetic_client(Arc::clone(&transport), 5);
    #[cfg(feature = "builtin-fetch-doc")]
    let fetch_provider = fetch_doc_provider(client.clone());

    for host in ["dual.example.com", "dual6.example.com"] {
        let url = format!("https://{host}/mcp");
        transport.clear();
        let err = mcp_connect_error(&url, client.clone()).await;
        assert_ssrf_policy_denied(&err, "mcp_http");
        assert_eq!(transport.len(), 0);

        #[cfg(feature = "builtin-fetch-doc")]
        {
            let doc_url = format!("https://{host}/doc");
            let err = fetch_doc_error(&fetch_provider, &doc_url).await;
            assert_ssrf_policy_denied(&err, "builtin.fetch_doc");
            assert_eq!(transport.len(), 0);
        }
    }

    transport.clear();
    let empty_mcp = mcp_connect_error("https://empty.example.com/mcp", client.clone()).await;
    assert_eq!(empty_mcp.kind(), ErrorKind::Transient);
    let SolenError::Transient { component, detail } = &empty_mcp else {
        panic!("expected Transient, got {empty_mcp:?}");
    };
    assert_eq!(*component, "mcp_http");
    assert_eq!(detail, "dns returned zero addresses");
    assert_eq!(transport.len(), 0);

    #[cfg(feature = "builtin-fetch-doc")]
    {
        let empty_doc = fetch_doc_error(&fetch_provider, "https://empty.example.com/doc").await;
        assert_eq!(empty_doc.kind(), ErrorKind::Transient);
        let SolenError::Transient { component, detail } = &empty_doc else {
            panic!("expected Transient, got {empty_doc:?}");
        };
        assert_eq!(*component, "builtin.fetch_doc");
        assert_eq!(detail, "dns returned zero addresses");
        assert_eq!(transport.len(), 0);
    }
}

#[tokio::test]
async fn https_to_http_downgrade_redirect_blocked_on_first_hop() {
    let transport = RecordingTransport::new(|_hop| {
        Ok(redirect(
            StatusCode::FOUND,
            "http://downgrade.example.com/plain",
        ))
    });
    let client = synthetic_client(Arc::clone(&transport), 5);

    let err = mcp_connect_error("https://origin.example.com/mcp", client.clone()).await;
    assert_ssrf_policy_denied(&err, "mcp_http");
    assert_first_hop_only(&transport, "https://origin.example.com/mcp");

    #[cfg(feature = "builtin-fetch-doc")]
    {
        let provider = fetch_doc_provider(client);
        transport.clear();
        let err = fetch_doc_error(&provider, "https://origin.example.com/start").await;
        assert_ssrf_policy_denied(&err, "builtin.fetch_doc");
        assert_first_hop_only(&transport, "https://origin.example.com/start");
    }
}

#[tokio::test]
async fn redirect_hop_exhaustion_fails_permanent() {
    let transport = RecordingTransport::new(|_hop| {
        Ok(redirect(
            StatusCode::FOUND,
            "https://origin.example.com/loop",
        ))
    });
    let client = synthetic_client(Arc::clone(&transport), 2);

    let err = mcp_connect_error("https://origin.example.com/mcp", client.clone()).await;
    assert_eq!(err.kind(), ErrorKind::Permanent);
    let SolenError::Permanent { component, detail } = &err else {
        panic!("expected Permanent, got {err:?}");
    };
    assert_eq!(*component, "mcp_http");
    assert!(detail.contains("exceeded max redirects (2)"));
    assert_eq!(transport.len(), 3);

    #[cfg(feature = "builtin-fetch-doc")]
    {
        let provider = fetch_doc_provider(client);
        transport.clear();
        let err = fetch_doc_error(&provider, "https://origin.example.com/start").await;
        assert_eq!(err.kind(), ErrorKind::Permanent);
        let SolenError::Permanent { component, detail } = &err else {
            panic!("expected Permanent, got {err:?}");
        };
        assert_eq!(*component, "builtin.fetch_doc");
        assert!(detail.contains("exceeded max redirects (2)"));
        assert_eq!(transport.len(), 3);
    }
}

#[tokio::test]
async fn redirects_301_302_307_308_to_private_loopback_imds_blocked() {
    let target = Arc::new(Mutex::new((
        StatusCode::MOVED_PERMANENTLY,
        String::from("https://127.0.0.1/secret"),
    )));
    let state = Arc::clone(&target);
    let transport = RecordingTransport::new(move |_hop| {
        let (status, location) = {
            let guard = state.lock().expect("target lock");
            (*guard).clone()
        };
        Ok(redirect(status, &location))
    });
    let client = synthetic_client(Arc::clone(&transport), 5);
    #[cfg(feature = "builtin-fetch-doc")]
    let fetch_provider = fetch_doc_provider(client.clone());

    let statuses = [
        StatusCode::MOVED_PERMANENTLY,
        StatusCode::FOUND,
        StatusCode::TEMPORARY_REDIRECT,
        StatusCode::PERMANENT_REDIRECT,
    ];
    let hosts = [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "0.0.0.0",
        "100.64.0.1",
        "[::1]",
        "[fc00::1]",
        "[fe80::1]",
        "[::ffff:127.0.0.1]",
        "[::ffff:169.254.169.254]",
        "internal.example.com",
    ];

    for status in statuses {
        for host in hosts {
            {
                let mut guard = target.lock().expect("target lock");
                *guard = (status, format!("https://{host}/secret"));
            }
            transport.clear();
            let err = mcp_connect_error("https://origin.example.com/mcp", client.clone()).await;
            assert_ssrf_policy_denied(&err, "mcp_http");
            assert_first_hop_only(&transport, "https://origin.example.com/mcp");

            #[cfg(feature = "builtin-fetch-doc")]
            {
                transport.clear();
                let err =
                    fetch_doc_error(&fetch_provider, "https://origin.example.com/start").await;
                assert_ssrf_policy_denied(&err, "builtin.fetch_doc");
                assert_first_hop_only(&transport, "https://origin.example.com/start");
            }
        }
    }
}

struct StaticSecretStore(BTreeMap<String, String>);

impl SecretStore for StaticSecretStore {
    fn resolve<'a>(
        &'a self,
        secret_ref: &'a str,
    ) -> BoxFuture<'a, Result<Option<SecretValue>, SolenError>> {
        let found = self.0.get(secret_ref).cloned().map(SecretValue::new);
        Box::pin(async move { Ok(found) })
    }

    fn put<'a>(
        &'a self,
        _name: &'a str,
        _value: &'a SecretValue,
        _updated_unix: i64,
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async { Ok(()) })
    }

    fn delete<'a>(&'a self, _name: &'a str) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async { Ok(()) })
    }

    fn list_names(&self) -> BoxFuture<'_, Result<Vec<String>, SolenError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

#[tokio::test]
async fn cross_origin_redirect_strips_auth_session_and_custom_headers_without_leaking() {
    let transport = RecordingTransport::new(|hop| {
        if hop.url.host_str() == Some(ORIGIN) && hop.url.path() == "/start" {
            return Ok(redirect(
                StatusCode::TEMPORARY_REDIRECT,
                "https://other.example.com/end",
            ));
        }
        Ok(reply(
            StatusCode::OK,
            &[("content-type", "text/plain")],
            b"arrived",
        ))
    });
    let client = synthetic_client(Arc::clone(&transport), 5);

    let mut req = SsrfRequest::get("https://origin.example.com/start");
    req.headers.insert(
        AUTHORIZATION,
        HeaderValue::from_static("Bearer synthetic-secret-10001"),
    );
    req.headers
        .insert(http::header::COOKIE, HeaderValue::from_static("sid=10001"));
    req.headers.insert(
        HeaderName::from_static("mcp-session-id"),
        HeaderValue::from_static("sess-10001"),
    );
    req.headers.insert(
        HeaderName::from_static("x-api-key"),
        HeaderValue::from_static("custom-auth-10001"),
    );
    req.headers
        .insert(ACCEPT, HeaderValue::from_static("application/json"));
    req.headers
        .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    let resp = client
        .send_buffered(req, 4096, None)
        .await
        .expect("cross-origin redirect succeeds");
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resp.body, b"arrived");
    let hops = transport.hops();
    assert_eq!(hops.len(), 2);
    let first = hops.first().expect("first hop");
    let second = hops.get(1).expect("second hop");
    assert_eq!(first.url.as_str(), "https://origin.example.com/start");
    assert_eq!(
        first
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok()),
        Some("Bearer synthetic-secret-10001")
    );
    assert_eq!(
        first
            .headers
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok()),
        Some("sess-10001")
    );
    assert_eq!(second.url.as_str(), "https://other.example.com/end");
    assert!(second.headers.get(AUTHORIZATION).is_none());
    assert!(second.headers.get("cookie").is_none());
    assert!(second.headers.get("mcp-session-id").is_none());
    assert!(second.headers.get("x-api-key").is_none());
    assert_eq!(
        second.headers.get(ACCEPT).and_then(|v| v.to_str().ok()),
        Some("application/json")
    );
    assert_eq!(
        second
            .headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("text/plain")
    );
}

#[tokio::test]
async fn same_origin_redirect_preserves_auth_session_and_custom_headers() {
    let transport = RecordingTransport::new(|hop| {
        if hop.url.host_str() == Some(ORIGIN) && hop.url.path() == "/same-start" {
            return Ok(redirect(
                StatusCode::TEMPORARY_REDIRECT,
                "https://origin.example.com/same-end",
            ));
        }
        Ok(reply(
            StatusCode::OK,
            &[("content-type", "text/plain")],
            b"arrived",
        ))
    });
    let client = synthetic_client(Arc::clone(&transport), 5);
    let mut same_req = SsrfRequest::get("https://origin.example.com/same-start");
    same_req.headers.insert(
        AUTHORIZATION,
        HeaderValue::from_static("Bearer synthetic-secret-10001"),
    );
    same_req.headers.insert(
        HeaderName::from_static("mcp-session-id"),
        HeaderValue::from_static("sess-10001"),
    );
    same_req.headers.insert(
        HeaderName::from_static("x-api-key"),
        HeaderValue::from_static("custom-auth-10001"),
    );
    let same_resp = client
        .send_buffered(same_req, 4096, None)
        .await
        .expect("same-origin redirect succeeds");
    assert_eq!(same_resp.status, StatusCode::OK);
    let same_hops = transport.hops();
    assert_eq!(same_hops.len(), 2);
    let same_second = same_hops.get(1).expect("same-origin second hop");
    assert_eq!(
        same_second.url.as_str(),
        "https://origin.example.com/same-end"
    );
    assert_eq!(
        same_second
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok()),
        Some("Bearer synthetic-secret-10001")
    );
    assert_eq!(
        same_second
            .headers
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok()),
        Some("sess-10001")
    );
    assert_eq!(
        same_second
            .headers
            .get("x-api-key")
            .and_then(|v| v.to_str().ok()),
        Some("custom-auth-10001")
    );
}

#[tokio::test]
async fn mcp_http_cross_origin_redirect_does_not_forward_authorization_or_session_id() {
    let transport = RecordingTransport::new(|hop| {
        if hop.method == Method::DELETE {
            return Ok(reply(StatusCode::OK, &[], b""));
        }
        let Some(req) = parse_rpc(hop) else {
            return Ok(reply(StatusCode::BAD_REQUEST, &[], b""));
        };
        let Some(id) = req.get("id").cloned() else {
            return Ok(reply(StatusCode::OK, &[], b""));
        };
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        if method == "tools/call" && hop.url.host_str() == Some(ORIGIN) {
            return Ok(redirect(
                StatusCode::TEMPORARY_REDIRECT,
                "https://other.example.com/mcp",
            ));
        }
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": rpc_result(method)
        });
        let body = if method == "tools/call" && hop.url.host_str() == Some("other.example.com") {
            json!({
                "jsonrpc": "2.0",
                "id": payload.get("id").cloned().unwrap_or(json!(null)),
                "result": {"content": [{"type": "text", "text": "redirected-ok"}]}
            })
        } else {
            payload
        };
        Ok(json_reply(&body, Some("sess-10001")))
    });
    let client = synthetic_client(Arc::clone(&transport), 5);
    let mut secrets = BTreeMap::new();
    secrets.insert("mcp_tok".to_owned(), "sk-synthetic-mcp-10001".to_owned());
    let secret_store: Arc<dyn SecretStore> = Arc::new(StaticSecretStore(secrets));
    let cfg = mcp_cfg(
        "cross_origin_mcp",
        "https://origin.example.com/mcp",
        &["docs.echo"],
        Some("mcp_tok"),
    );
    let provider = McpHttpProvider::connect(&cfg, client, Some(&secret_store))
        .await
        .expect("connect succeeds on same origin");
    assert_eq!(provider.list_tools().len(), 1);
    transport.clear();

    let out = provider
        .call(&call_ctx(), "docs.echo", json!({"q": "synthetic"}))
        .await
        .expect("redirected tools/call succeeds without credentials");
    assert_eq!(out.content, "redirected-ok");
    let hops = transport.hops();
    assert_eq!(hops.len(), 2);
    let first = hops.first().expect("first hop");
    let second = hops.get(1).expect("redirected hop");
    assert_eq!(first.url.as_str(), "https://origin.example.com/mcp");
    assert_eq!(
        first
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok()),
        Some("Bearer sk-synthetic-mcp-10001")
    );
    assert_eq!(
        first
            .headers
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok()),
        Some("sess-10001")
    );
    assert_eq!(second.url.as_str(), "https://other.example.com/mcp");
    assert_eq!(second.method, Method::POST);
    assert!(second.headers.get(AUTHORIZATION).is_none());
    assert!(second.headers.get("mcp-session-id").is_none());
    assert_eq!(
        second
            .headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/json")
    );
    assert_eq!(
        second.headers.get(ACCEPT).and_then(|v| v.to_str().ok()),
        Some("application/json, text/event-stream")
    );
}

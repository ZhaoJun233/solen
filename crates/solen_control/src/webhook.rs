//! Callback transport only. Platform authentication stays inside the adapter.
use super::ControlPlaneState;
use axum::{
    Router,
    extract::{Request, State},
    http::{HeaderMap, StatusCode as Status, header},
    response::{IntoResponse, Response},
    routing::post,
};
use futures_util::StreamExt as _;
use solen_core::ports::{WebhookHeaderSpec, WebhookHttpStatus, WebhookIngressPort, WebhookRequest};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::OwnedSemaphorePermit;

pub(super) fn webhook_router(state: &ControlPlaneState) -> Router<ControlPlaneState> {
    let mut router = Router::new();
    for adapter in &state.webhooks {
        let port = adapter.clone();
        router = router.route(
            adapter.mount_path(),
            post(move |State(state), req: Request| handle(state, port, req)),
        );
    }
    router.method_not_allowed_fallback(|| async {
        ([(header::ALLOW, "POST")], Error::Method.response()).into_response()
    })
}
fn response(status: Status, body: String) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        body,
    )
        .into_response()
}
#[derive(Clone, Copy)]
enum Error {
    Method,
    Encoding,
    Unauthorized,
    Unavailable,
    Closing,
    Limit,
    Body,
    Timeout,
}
impl Error {
    fn response(self) -> Response {
        let (status, code) = match self {
            Self::Method => (Status::METHOD_NOT_ALLOWED, "method_not_allowed"),
            Self::Encoding => (
                Status::UNSUPPORTED_MEDIA_TYPE,
                "unsupported_content_encoding",
            ),
            Self::Unauthorized => (Status::UNAUTHORIZED, "unauthorized"),
            Self::Unavailable => (Status::SERVICE_UNAVAILABLE, "temporarily_unavailable"),
            Self::Closing => (Status::SERVICE_UNAVAILABLE, "service_shutting_down"),
            Self::Limit => (Status::PAYLOAD_TOO_LARGE, "payload_too_large"),
            Self::Body => (Status::BAD_REQUEST, "invalid_request_body"),
            Self::Timeout => (Status::SERVICE_UNAVAILABLE, "request_timeout"),
        };
        response(status, format!(r#"{{"error":"{code}"}}"#))
    }
}
fn extract<'a>(
    headers: &'a HeaderMap,
    spec: WebhookHeaderSpec,
    body: &'a [u8],
) -> Result<WebhookRequest<'a>, Error> {
    let single = |name: &str| {
        let mut values = headers.get_all(name).iter();
        let Some(value) = values.next() else {
            return Ok(None);
        };
        let v = value.to_str().map_err(|_err| Error::Unauthorized)?;
        if values.next().is_some()
            || v.is_empty()
            || v.len() > 512
            || v.bytes().any(|b| !b.is_ascii_graphic() || b == b',')
        {
            return Err(Error::Unauthorized);
        }
        Ok(Some(v))
    };
    let timestamp = single(spec.timestamp)?;
    if timestamp.is_some_and(|s| s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit())) {
        return Err(Error::Unauthorized);
    }
    Ok(WebhookRequest {
        signature: single(spec.signature)?,
        timestamp,
        nonce: spec.nonce.map(single).transpose()?.flatten(),
        auxiliary: spec.auxiliary.map(single).transpose()?.flatten(),
        body,
    })
}
async fn handle(
    state: ControlPlaneState,
    port: Arc<dyn WebhookIngressPort>,
    req: Request,
) -> Response {
    let Some(deadline) =
        tokio::time::Instant::now().checked_add(Duration::from_millis(port.request_deadline_ms()))
    else {
        return Error::Unavailable.response();
    };
    tokio::select! {biased;
    ()=state.shutdown_token.cancelled()=>Error::Closing.response(),
    ()=tokio::time::sleep_until(deadline)=>Error::Timeout.response(),
    result=process(&state,port,req)=>result.unwrap_or_else(Error::response),
    }
}
async fn process(
    state: &ControlPlaneState,
    port: Arc<dyn WebhookIngressPort>,
    req: Request,
) -> Result<Response, Error> {
    // Subscribe before checking the gate: drain cannot miss an admission racing shutdown.
    let lease = state.sessions.subscribe();
    if state.shutdown_token.is_cancelled() {
        return Err(Error::Closing);
    }
    let permit = state
        .webhook_concurrency
        .clone()
        .try_acquire_owned()
        .map_err(|_err| Error::Unavailable)?;
    let (parts, body) = req.into_parts();
    let headers = parts.headers;
    if headers
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .any(|v| !v.is_empty() && !v.as_bytes().eq_ignore_ascii_case(b"identity"))
    {
        return Err(Error::Encoding);
    }
    let spec = port.header_spec();
    extract(&headers, spec, &[])?;
    let declared = headers
        .get(header::CONTENT_LENGTH)
        .map(|v| {
            v.to_str()
                .map_err(|_err| Error::Body)?
                .parse::<usize>()
                .map_err(|_err| Error::Body)
        })
        .transpose()?;
    let max = port.max_body_bytes();
    if declared.is_some_and(|n| n > max) {
        return Err(Error::Limit);
    }
    let acquire = |n| {
        state
            .webhook_inflight_body_bytes
            .clone()
            .try_acquire_many_owned(u32::try_from(n).map_err(|_err| Error::Unavailable)?)
            .map_err(|_err| Error::Unavailable)
    };
    let mut bytes: OwnedSemaphorePermit = acquire(declared.unwrap_or_default())?;
    let mut data = Vec::new();
    let mut stream = body.into_data_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_err| Error::Body)?;
        let len = data.len().saturating_add(chunk.len());
        if len > max {
            return Err(Error::Limit);
        }
        if len > bytes.num_permits() {
            bytes.merge(acquire(len.saturating_sub(bytes.num_permits()))?);
        }
        data.extend_from_slice(&chunk);
        tokio::task::consume_budget().await;
    }
    if declared.is_some_and(|len| len != data.len()) {
        return Err(Error::Body);
    }
    if state.shutdown_token.is_cancelled() {
        return Err(Error::Closing);
    }
    // Dropping the HTTP waiter detaches, but does not cancel, this leased commit.
    tokio::spawn(async move {
        let _leases = (lease, permit, bytes);
        let result = port
            .handle_webhook(extract(&headers, spec, &data)?)
            .await
            .map_err(|_err| Error::Unavailable)?;
        let status = match result.status {
            WebhookHttpStatus::Ok => Status::OK,
            WebhookHttpStatus::BadRequest => Status::BAD_REQUEST,
            WebhookHttpStatus::Unauthorized => Status::UNAUTHORIZED,
            WebhookHttpStatus::Forbidden => Status::FORBIDDEN,
            WebhookHttpStatus::TooManyRequests => Status::TOO_MANY_REQUESTS,
            WebhookHttpStatus::ServiceUnavailable => Status::SERVICE_UNAVAILABLE,
        };
        Ok(response(status, result.body))
    })
    .await
    .map_err(|_err| Error::Unavailable)?
}

#[cfg(test)]
mod tests {
    use super::{
        Arc, ControlPlaneState, Response, Status, WebhookHeaderSpec, WebhookIngressPort,
        WebhookRequest, header,
    };
    use aster_forge_utils::time::SystemClock;
    use axum::{
        Router,
        body::{Body, Bytes},
        http::{HeaderValue, Request},
    };
    use solen_core::{
        channel::ChannelKind,
        error::SolenError,
        ports::{BoxFuture, WebhookHttpStatus, WebhookResponse},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;
    use tower::ServiceExt as _;
    #[derive(Default)]
    struct Stub {
        started: Notify,
        release: Notify,
        completed: AtomicUsize,
    }
    impl WebhookIngressPort for Stub {
        fn channel_kind(&self) -> ChannelKind {
            ChannelKind::Feishu
        }
        fn mount_path(&self) -> &'static str {
            "/callback"
        }
        fn max_body_bytes(&self) -> usize {
            8
        }
        fn request_deadline_ms(&self) -> u64 {
            2500
        }
        fn header_spec(&self) -> WebhookHeaderSpec {
            WebhookHeaderSpec {
                signature: "x-sign",
                timestamp: "x-time",
                nonce: Some("x-nonce"),
                auxiliary: Some("x-extra"),
            }
        }
        fn handle_webhook<'a>(
            &'a self,
            req: WebhookRequest<'a>,
        ) -> BoxFuture<'a, Result<WebhookResponse, SolenError>> {
            Box::pin(async move {
                if req.body == b"hold" {
                    self.started.notify_one();
                    self.release.notified().await;
                    self.completed.fetch_add(1, Ordering::AcqRel);
                    return Err(SolenError::Transient {
                        component: "stub",
                        detail: "compensated".into(),
                    });
                }
                Ok(WebhookResponse {
                    status: if req.signature == Some("reject") {
                        WebhookHttpStatus::Unauthorized
                    } else {
                        WebhookHttpStatus::Ok
                    },
                    body: "{}".into(),
                })
            })
        }
    }
    fn setup() -> (Router, ControlPlaneState, Arc<Stub>) {
        let stub = Arc::new(Stub::default());
        let state = ControlPlaneState::new("test", Arc::new(SystemClock))
            .with_webhook(stub.clone())
            .expect("register");
        let metrics = aster_forge_metrics::MetricsProvider::builder()
            .with_prometheus()
            .expect("metrics")
            .build()
            .expect("build");
        (crate::build_router(state.clone(), metrics), state, stub)
    }
    fn post(body: Body) -> Request<Body> {
        Request::post("/callback").body(body).expect("request")
    }
    async fn check(router: &Router, req: Request<Body>, status: Status) -> Response {
        let res = router.clone().oneshot(req).await.expect("response");
        assert_eq!(res.status(), status);
        for (key, value) in [
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
        ] {
            assert_eq!(res.headers().get(key).expect("header"), value);
        }
        assert!(!res.headers().contains_key(header::WWW_AUTHENTICATE));
        res
    }
    #[tokio::test]
    async fn webhook_methods_strict_headers_and_raw_body_errors() {
        let (router, _, _) = setup();
        for method in ["GET", "PUT", "OPTIONS", "HEAD", "DELETE"] {
            let mut req = post(Body::empty());
            *req.method_mut() = method.parse().expect("method");
            let res = check(&router, req, Status::METHOD_NOT_ALLOWED).await;
            assert_eq!(res.headers().get(header::ALLOW).expect("allow"), "POST");
        }
        for name in ["x-sign", "x-time", "x-nonce", "x-extra"] {
            let mut req = post(Body::empty());
            req.headers_mut()
                .append(name, HeaderValue::from_static("1"));
            req.headers_mut()
                .append(name, HeaderValue::from_static("2"));
            check(&router, req, Status::UNAUTHORIZED).await;
        }
        for (name, v) in [
            ("x-sign", "a,b"),
            ("x-sign", " a"),
            ("x-sign", "b\t"),
            ("x-sign", "reject"),
            ("x-time", "1x"),
            ("x-time", "123456789012345678901"),
            ("x-extra", &"a".repeat(513)),
        ] {
            let mut req = post(Body::empty());
            req.headers_mut()
                .insert(name, HeaderValue::from_str(v).expect("value"));
            check(&router, req, Status::UNAUTHORIZED).await;
        }
        let mut req = post(Body::empty());
        req.headers_mut()
            .insert("x-sign", HeaderValue::from_bytes(&[255]).expect("bytes"));
        check(&router, req, Status::UNAUTHORIZED).await;
        for (name, value, status) in [
            (
                header::CONTENT_ENCODING,
                "gzip",
                Status::UNSUPPORTED_MEDIA_TYPE,
            ),
            (header::CONTENT_ENCODING, "Identity", Status::OK),
            (header::CONTENT_LENGTH, "9", Status::PAYLOAD_TOO_LARGE),
            (header::CONTENT_LENGTH, "7", Status::BAD_REQUEST),
        ] {
            let mut req = post(Body::empty());
            req.headers_mut()
                .insert(name, HeaderValue::from_static(value));
            check(&router, req, status).await;
        }
        check(
            &router,
            post(Body::from("123456789")),
            Status::PAYLOAD_TOO_LARGE,
        )
        .await;
        let body = Body::from_stream(futures_util::stream::iter([Err::<Bytes, _>(
            std::io::Error::other("interrupted"),
        )]));
        check(&router, post(body), Status::BAD_REQUEST).await;
    }
    fn slow() -> Body {
        Body::from_stream(futures_util::stream::pending::<Result<Bytes, std::io::Error>>())
    }
    #[tokio::test]
    async fn webhook_slow_body_deadline_and_cancellation() {
        let (router, state, _) = setup();
        let res = check(&router, post(slow()), Status::SERVICE_UNAVAILABLE).await;
        assert_eq!(
            axum::body::to_bytes(res.into_body(), 128)
                .await
                .expect("body"),
            r#"{"error":"request_timeout"}"#
        );
        let pending = check(&router, post(slow()), Status::SERVICE_UNAVAILABLE);
        tokio::pin!(pending);
        assert!(futures_util::poll!(&mut pending).is_pending());
        state.stop_channel_ingress();
        pending.await;
        state.drain_channel_ingress().await;
        check(&router, post(Body::empty()), Status::SERVICE_UNAVAILABLE).await;
        assert!(!state.is_ready());
    }
    #[tokio::test]
    async fn webhook_commit_outlives_client_and_keeps_both_budgets_until_compensated() {
        let (router, state, stub) = setup();
        let task = tokio::spawn(router.clone().oneshot(post(Body::from("hold"))));
        stub.started.notified().await;
        task.abort();
        assert!(task.await.is_err());
        let concurrency = state
            .webhook_concurrency
            .try_acquire_many(63)
            .expect("remaining");
        check(&router, post(Body::empty()), Status::SERVICE_UNAVAILABLE).await;
        drop(concurrency);
        let bytes = state
            .webhook_inflight_body_bytes
            .try_acquire_many(8_388_604)
            .expect("remaining");
        check(&router, post(Body::from("x")), Status::SERVICE_UNAVAILABLE).await;
        drop(bytes);
        let drain = state.drain_channel_ingress();
        tokio::pin!(drain);
        assert!(futures_util::poll!(&mut drain).is_pending());
        stub.release.notify_one();
        drain.await;
        assert_eq!(stub.completed.load(Ordering::Acquire), 1);
        assert_eq!(state.webhook_concurrency.available_permits(), 64);
        assert_eq!(
            state.webhook_inflight_body_bytes.available_permits(),
            8_388_608
        );
    }
    #[test]
    fn webhook_debug_hides_headers_body_and_challenge() {
        let req = WebhookRequest {
            body: b"sensitive",
            signature: Some("sensitive"),
            timestamp: None,
            nonce: None,
            auxiliary: None,
        };
        let res = WebhookResponse {
            status: WebhookHttpStatus::Ok,
            body: "sensitive".into(),
        };
        assert!(!format!("{req:?} {res:?}").contains("sensitive"));
    }
}

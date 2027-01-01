use super::*;
use axum::{
    Json, Router,
    http::{HeaderMap, StatusCode, Uri},
    routing::post,
};
use solen_core::{
    channel::ConversationKey,
    ports::{InboundMessage, WebhookAdmissionRequest},
};
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering::SeqCst};
use tokio::{net::TcpListener, sync::Barrier};
mod token_time;

// Independent .NET AES-CBC / SHA256 fixtures; IV = 00..0f, UTF-8, PKCS7.
const CHALLENGE:&[u8]=br#"{"encrypt":"AAECAwQFBgcICQoLDA0OD/iH9pwB8nsSBlEo5gS5ImMo+PQWV/ze2AQFdDbe5Zm3qzbm9RcHhD4b2acN3BGQqEnMB9yFDVsi7sGH4uqSntuUw2kE6Tuyhhc7A6fQQu33"}"#;
const SIG: &str = "e086b41402c09580032a2da6e9e8818275d46820b083d2ac99de2c9f9ea898ba";
const WRONG:&[u8]=br#"{"encrypt":"AAECAwQFBgcICQoLDA0OD/iH9pwB8nsSBlEo5gS5ImMo+PQWV/ze2AQFdDbe5Zm3RIpNgeZJSMTgc6UeD+GsKbPvhw6vNTLM7UxYCilK90I="}"#;
const DUP:&[u8]=br#"{"encrypt":"AAECAwQFBgcICQoLDA0OD/iH9pwB8nsSBlEo5gS5ImMo+PQWV/ze2AQFdDbe5Zm3qzbm9RcHhD4b2acN3BGQqPZO63/GrTdjdMzaOMp1XWgljUHlfDhpG9TLcT3QdhKhnLLrQ8rPnrUeEVnvuESJ7Q=="}"#;
const BUSINESS:&[u8]=br#"{"encrypt":"AAECAwQFBgcICQoLDA0OD5MuE1Ykr6RJ4kAfZhZ4HIqLXj+5a5ehM6XS8m/WVhLxpTV3/9+Eq0fDGqBaQjVmylFADufbRDv9zIn8vInRqBlHj1YP3kMZXOuWskSIOWb+/b3zll1f6k/k6t4CzXwYWmy0MbdOOPeOtTBZk0YRcszGKD8p6xPLYJVHqNjFWKdLixouVHHo5QSpCfYE4/BSdOo0WBy1xOK4pl6X64HS26hv7+JpEth3IgH5Ps15ulv8koeAT8ZnislwDjFHaC7H1VbduYki/JMCpNlFZw8lYxmJ6bmrWZK8V3ur1AGv21drYf3NzTBKCDuG54swnc4FoCv8VEeSnQdhCx8oiOW9f6U7oNl9WvhfHaWrGdhL24Da8l6GSoAF+IOFCJLrvhZ26Ny/VIVHJcWQZtXT+m9yLhd5ovynj8w3azR4KBSI9/14xUUGglZEGYR/FY04hNKrp5Gao8gC7FB+1jEm4RnqiCI="}"#;
const EVENT_SIG: &str = "0003c38d51ace8e7ca03a9a1d503c52c4812eae251f18f08067d331d9ad3d5cb";
struct Fixture {
    now: AtomicI64,
    secret: Mutex<Option<String>>,
    admissions: AtomicUsize,
    busy: AtomicUsize,
}
impl TimeSource for Fixture {
    fn now(&self) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::from_timestamp(self.now.load(SeqCst), 0).expect("time")
    }
}
impl SecretStore for Fixture {
    fn resolve<'a>(
        &'a self,
        name: &'a str,
    ) -> BoxFuture<'a, Result<Option<SecretValue>, SolenError>> {
        Box::pin(async move {
            Ok(match name {
                "verification" => Some(SecretValue::new("test-token")),
                "key" => Some(SecretValue::new("synthetic-key")),
                "slow" => std::future::pending().await,
                _ => self.secret.lock().unwrap().clone().map(SecretValue::new),
            })
        })
    }
    fn put<'a>(
        &'a self,
        _: &'a str,
        _: &'a SecretValue,
        _: i64,
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async { Ok(()) })
    }
    fn delete<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async { Ok(()) })
    }
    fn list_names(&self) -> BoxFuture<'_, Result<Vec<String>, SolenError>> {
        Box::pin(async { Ok(vec![]) })
    }
}
impl InboundDispatchPort for Fixture {
    fn dispatch(&self, _: InboundMessage) -> BoxFuture<'_, Result<(), SolenError>> {
        Box::pin(async { Err(denied()) })
    }
    fn admit_webhook(
        &self,
        req: WebhookAdmissionRequest,
    ) -> BoxFuture<'_, Result<Admission, SolenError>> {
        Box::pin(async move {
            self.admissions.fetch_add(1, SeqCst);
            if self.busy.swap(0, SeqCst) > 0 {
                return Ok(Admission::Busy { reason: "full" });
            }
            assert_eq!(req.dedup_keys, ["message:om1", "event:ev1"]);
            assert_eq!(req.enrichment.unwrap().image_locators, ["img1"]);
            req.on_admitted.unwrap().on_admitted();
            Ok(Admission::Accepted)
        })
    }
}
fn setup() -> (FeishuChannel, Arc<Fixture>) {
    let f = Arc::new(Fixture {
        now: AtomicI64::new(1_700_000_000),
        secret: Mutex::new(Some("synthetic".into())),
        admissions: AtomicUsize::default(),
        busy: AtomicUsize::default(),
    });
    let cfg = FeishuConfig {
        enabled: true,
        app_id: Some("app1".into()),
        app_secret_ref: Some("app".into()),
        encrypt_key_ref: Some("key".into()),
        verification_token_ref: Some("verification".into()),
        max_outbound_chars: 100,
        ..Default::default()
    };
    let deps = FeishuDeps {
        clock: f.clone(),
        secrets: f.clone(),
        ingress: f.clone(),
        images: Arc::new(ImageFetcher::new().with_allow_loopback_for_test()),
        budget: GlobalMediaBudget::default(),
    };
    (FeishuChannel::new(cfg, deps).unwrap(), f)
}
fn plain(body: &[u8]) -> WebhookRequest<'_> {
    WebhookRequest {
        signature: None,
        timestamp: None,
        nonce: None,
        auxiliary: None,
        body,
    }
}
fn signed<'a>(body: &'a [u8], signature: &'a str) -> WebhookRequest<'a> {
    WebhookRequest {
        signature: Some(signature),
        timestamp: Some("1700000000"),
        nonce: Some("n1"),
        ..plain(body)
    }
}
#[test]
fn independent_vectors() {
    assert!(crypto::verify(
        "1700000000",
        "n1",
        "synthetic-key",
        CHALLENGE,
        SIG
    ));
    assert!(!crypto::verify(
        "1700000000",
        "n1",
        "synthetic-key",
        BUSINESS,
        SIG
    ));
    let value = crypto::object(CHALLENGE).unwrap();
    let cipher = value.get("encrypt").unwrap().as_str().unwrap();
    assert_eq!(
        crypto::decrypt("synthetic-key", cipher),
        Some(json!({"type":"url_verification","token":"test-token","challenge":"hello"}))
    );
    for bad in [
        "!",
        "AA==",
        "AAECAwQFBgcICQoLDA0ODw==",
        &cipher.replace("Qu33", "Qu34"),
    ] {
        assert!(crypto::decrypt("synthetic-key", bad).is_none());
    }
    for body in [
        r#"{"encrypt":1,"encrypt":2}"#,
        r#"{"header":{"token":1,"\u0074oken":2}}"#,
        r#"{"event":[{"x":0,"x":1}]}"#,
        "{} {}",
        "[]",
    ] {
        assert!(crypto::object(body.as_bytes()).is_none());
    }
}
#[tokio::test]
async fn signed_challenge_headers_and_window() {
    let (ch, f) = setup();
    let r = signed(CHALLENGE, SIG);
    assert_eq!(
        ch.receive(r).await.unwrap().body,
        r#"{"challenge":"hello"}"#
    );
    for invalid in [
        WebhookRequest { nonce: None, ..r },
        WebhookRequest {
            timestamp: None,
            ..r
        },
        WebhookRequest {
            signature: None,
            ..r
        },
        signed(CHALLENGE, ""),
        signed(CHALLENGE, EVENT_SIG),
        signed(br#"{"encrypt":"x","token":"test-token"}"#, SIG),
    ] {
        assert_eq!(ch.receive(invalid).await, Err(Status::Unauthorized));
    }
    f.now.fetch_add(301, SeqCst);
    assert_eq!(ch.receive(r).await, Err(Status::Unauthorized));
    assert_eq!(f.admissions.load(SeqCst), 0);
}
#[tokio::test]
async fn unsigned_uniform_denial_and_independent_bucket() {
    let (ch, f, clock) = token_time::setup_timed();
    for body in [
        WRONG,
        DUP,
        BUSINESS,
        br#"{"encrypt":"!"}"#,
        br#"{"encrypt":"!","challenge":"x"}"#,
    ] {
        assert_eq!(
            ch.handle_webhook(plain(body)).await.unwrap(),
            failure(Status::Unauthorized)
        );
    }
    assert_eq!(
        ch.receive(plain(CHALLENGE)).await,
        Err(Status::TooManyRequests)
    );
    assert!(ch.receive(signed(CHALLENGE, SIG)).await.is_ok());
    clock.0.fetch_add(6, SeqCst);
    assert_eq!(
        ch.receive(plain(CHALLENGE)).await.unwrap().body,
        r#"{"challenge":"hello"}"#
    );
    assert_eq!(f.admissions.load(SeqCst), 0);
}
#[tokio::test]
async fn no_challenge_downgrade_or_slow_resolution() {
    let (mut ch, _) = setup();
    ch.config.verification_token_ref = None;
    assert_eq!(
        ch.receive(plain(CHALLENGE)).await,
        Err(Status::Unauthorized)
    );
    ch.config.encrypt_key_ref = Some("slow".into());
    ch.config.challenge_deadline_ms = 10;
    assert_eq!(
        tokio::time::timeout(Duration::from_millis(800), ch.receive(plain(CHALLENGE)))
            .await
            .unwrap(),
        Err(Status::Unauthorized)
    );
}
#[tokio::test]
async fn plaintext_token_cannot_be_overridden() {
    let (mut ch, _) = setup();
    ch.config.encrypt_key_ref = None;
    ch.config.allow_unencrypted_verification_token = true;
    let r = plain(br#"{"type":"url_verification","token":"test-token","challenge":"a\"b"}"#);
    assert_eq!(ch.receive(r).await.unwrap().body, r#"{"challenge":"a\"b"}"#);
    assert_eq!(
        ch.receive(WebhookRequest {
            auxiliary: Some("wrong"),
            ..r
        })
        .await,
        Err(Status::Unauthorized)
    );
    assert_eq!(ch.receive(plain(CHALLENGE)).await, Err(Status::BadRequest));
    for value in [String::new(), "a".repeat(257), "\n".into()] {
        let raw =
            json!({"type":"url_verification","token":"test-token","challenge":value}).to_string();
        assert_eq!(
            ch.receive(plain(raw.as_bytes())).await,
            Err(Status::Unauthorized)
        );
    }
    for (schema, app, token) in [
        ("1.0", "app1", "test-token"),
        ("2.0", "other", "test-token"),
        ("2.0", "app1", "bad"),
    ] {
        let raw = json!({"schema":schema,"header":{"app_id":app,"token":token}}).to_string();
        assert_eq!(
            ch.receive(plain(raw.as_bytes())).await,
            Err(Status::Unauthorized)
        );
    }
}
#[tokio::test]
async fn busy_retry_then_duplicate() {
    let (ch, f) = setup();
    let r = signed(BUSINESS, EVENT_SIG);
    f.busy.store(1, SeqCst);
    assert_eq!(ch.receive(r).await, Err(Status::ServiceUnavailable));
    assert!(ch.binding("feishu:group:oc1", "om1").is_err());
    assert_eq!(ch.receive(r).await.unwrap(), ok("accepted"));
    assert_eq!(ch.receive(r).await.unwrap(), ok("duplicate"));
    assert_eq!(f.admissions.load(SeqCst), 2);
}
#[tokio::test]
async fn replay_conflict_and_waiter() {
    let cache = NonceReplayCache::default();
    let key = (0, "a".to_owned());
    let ticket = cache.enter(key.clone(), b"a", 0, 1).await.unwrap().unwrap();
    assert!(matches!(
        cache.enter(key.clone(), b"b", 0, 1).await,
        Err(Status::Unauthorized)
    ));
    let (wait, ()) = tokio::join!(cache.enter(key.clone(), b"a", 0, 1), async {
        tokio::task::yield_now().await;
        ticket.accept();
    });
    assert!(wait.unwrap().is_none());
    assert!(
        cache
            .enter((2, "a".into()), b"b", 2, 1)
            .await
            .unwrap()
            .is_some()
    );
}
#[test]
fn identities_and_mentions() {
    let v = json!({"header":{"event_type":"im.message.receive_v1","event_id":"ev1"},"event":{"sender":{"sender_type":"user","sender_id":{"open_id":"ou1"}},"message":{"chat_type":"group","message_id":"om1","chat_id":"oc1","mentions":[{"key":"@_user_1","id":{"open_id":"bot"}}]}}});
    for (path, bad) in [
        ("/header/event_type", "other"),
        ("/event/sender/sender_type", "app"),
        ("/event/sender/sender_type", "bot"),
        ("/event/sender/sender_id/open_id", "bot"),
        ("/event/sender/sender_id/open_id", ""),
        ("/event/message/chat_type", "other"),
        ("/event/message/chat_id", "../"),
        ("/event/message/message_id", "a?b"),
    ] {
        let mut bad_event = v.clone();
        *bad_event.pointer_mut(path).unwrap() = bad.into();
        assert!(protocol::inbound(&bad_event, Some("bot"), 4).is_err());
    }
    assert!(
        !protocol::inbound(&v, None, 4)
            .unwrap()
            .0
            .message
            .mentions_bot
    );
    assert!(
        protocol::inbound(&v, Some("bot"), 4)
            .unwrap()
            .0
            .message
            .mentions_bot
    );
    let mut all = v;
    *all.pointer_mut("/event/message/mentions/0/key").unwrap() = "@_all".into();
    assert!(
        !protocol::inbound(&all, Some("bot"), 4)
            .unwrap()
            .0
            .message
            .mentions_bot
    );
    *all.pointer_mut("/event/message/chat_type").unwrap() = "p2p".into();
    assert_eq!(
        protocol::inbound(&all, None, 4)
            .unwrap()
            .0
            .message
            .conversation_key
            .as_str(),
        "feishu:dm:ou1"
    );
}
#[test]
fn quote_must_match_both_ids_and_not_be_deleted() {
    for (mid, chat, deleted, valid) in [
        ("m", "c", false, true),
        ("m", "other", false, false),
        ("m", "c", true, false),
        ("wrong", "c", false, false),
    ] {
        let value = json!({"data":{"items":[{"message_id":mid,"chat_id":chat,"deleted":deleted,"body":{"content":"{\"text\":\"preview\"}"}}]}});
        assert_eq!(protocol::preview(&value, "m", "c").is_some(), valid);
    }
}
async fn issue(ch: &FeishuChannel, ttl: u64) -> Result<IssuedToken, SolenError> {
    ch.tokens
        .get(|_, _| async move { Ok((SecretValue::new("same"), ttl)) })
        .await
}
#[tokio::test]
async fn concurrent_success_failure_and_backoff() {
    for success in [true, false] {
        let (ch, _, clock) = token_time::setup_timed();
        let barrier = Barrier::new(32);
        let calls = AtomicUsize::new(0);
        let results = futures_util::future::join_all((0..32).map(|_| async {
            barrier.wait().await;
            ch.tokens
                .get(|_, _| async {
                    calls.fetch_add(1, SeqCst);
                    tokio::task::yield_now().await;
                    if success {
                        Ok((SecretValue::new("same"), 60))
                    } else {
                        Err(failed())
                    }
                })
                .await
        }))
        .await;
        assert_eq!(calls.load(SeqCst), 1);
        assert_eq!(results.len(), 32);
        assert!(results.iter().all(|r| r.is_ok() == success));
        assert_eq!(issue(&ch, 60).await.is_ok(), success);
        clock.0.fetch_add(2, SeqCst);
        assert_eq!(issue(&ch, 60).await.unwrap().generation, 1);
    }
}
#[tokio::test]
async fn generation_rotation_and_request_start() {
    let (ch, f, clock) = token_time::setup_timed();
    let old = issue(&ch, 60).await.unwrap();
    ch.tokens.invalidate_generation(old.generation);
    let new = issue(&ch, 60).await.unwrap();
    assert!(new.generation > old.generation);
    ch.tokens.invalidate_generation(old.generation);
    assert_eq!(issue(&ch, 60).await.unwrap().generation, new.generation);
    *f.secret.lock().unwrap() = Some("rotated".into());
    assert!(issue(&ch, 60).await.unwrap().generation > new.generation);
    *f.secret.lock().unwrap() = None;
    assert!(issue(&ch, 60).await.is_err());
    *f.secret.lock().unwrap() = Some("new".into());
    let stale = ch
        .tokens
        .get(|_, _| async {
            *f.secret.lock().unwrap() = Some("other".into());
            Ok((SecretValue::new("stale"), 60))
        })
        .await;
    assert!(stale.is_err());
    for ttl in [1, 10, 15] {
        assert_ne!(
            issue(&ch, ttl).await.unwrap().generation,
            issue(&ch, ttl).await.unwrap().generation
        );
    }
    let first = ch
        .tokens
        .get(|_, _| async {
            clock.0.fetch_add(10, SeqCst);
            Ok((SecretValue::new("short"), 20))
        })
        .await
        .unwrap();
    clock.0.fetch_add(5, SeqCst);
    assert_ne!(first.generation, issue(&ch, 60).await.unwrap().generation);
}
#[tokio::test]
async fn dropping_refresh_wakes_subscriber() {
    let (ch, _) = setup();
    let mut first = Box::pin(ch.tokens.get(|_, _| std::future::pending()));
    assert!(futures_util::poll!(&mut first).is_pending());
    let mut second = Box::pin(issue(&ch, 20));
    assert!(futures_util::poll!(&mut second).is_pending());
    drop(first);
    assert!(
        tokio::time::timeout(Duration::from_secs(1), second)
            .await
            .unwrap()
            .is_ok()
    );
}
fn outbound(key: &str) -> OutboundMessage {
    OutboundMessage {
        conversation_key: ConversationKey::parse(key).unwrap(),
        reply_to_message_id: Some("om1".into()),
        blocks: vec![ContentBlock::Text {
            text: "a".repeat(250),
        }],
    }
}
#[tokio::test]
async fn thread_delivery_and_exact_retry_ids() {
    let (mut ch, _) = setup();
    ch.receive(signed(BUSINESS, EVENT_SIG)).await.unwrap();
    for key in ["official:group:oc1", "feishu:group:other", "feishu:dm:ou1"] {
        assert!(matches!(
            ch.send_with_receipt(&outbound(key), None).await,
            Err(SolenError::PolicyDenied { .. })
        ));
    }
    let log = Arc::new(Mutex::new(Vec::<Value>::new()));
    let capture = log.clone();
    let tokens = Arc::new(AtomicUsize::new(0));
    let count = tokens.clone();
    let app = Router::new()
        .route(
            "/open-apis/auth/v3/tenant_access_token/internal",
            post(move |Json(body): Json<Value>| async move {
                assert_eq!(body, json!({"app_id":"app1","app_secret":"synthetic"}));
                count.fetch_add(1, SeqCst);
                Json(json!({"code":0,"expire":300,"tenant_access_token":"synthetic"}))
            }),
        )
        .fallback(post(
            move |uri: Uri, headers: HeaderMap, Json(body): Json<Value>| {
                let capture = capture.clone();
                async move {
                    assert_eq!(uri.path(), "/open-apis/im/v1/messages/om1/reply");
                    assert_eq!(headers.get("authorization").unwrap(), "Bearer synthetic");
                    let mut seen = capture.lock().unwrap();
                    seen.push(body);
                    match seen.len() {
                        1 => (StatusCode::TOO_MANY_REQUESTS, Json(Value::Null)),
                        2 => (StatusCode::OK, Json(json!({"code":99_991_665}))),
                        n => (
                            StatusCode::OK,
                            Json(json!({"code":0,"data":{"message_id":format!("sent{n}")}})),
                        ),
                    }
                }
            },
        ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    ch.endpoint = Endpoint::local(listener.local_addr().unwrap());
    ch.network = ImageFetcher::new().with_allow_loopback_for_test();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let receipt = ch
        .send_with_receipt(&outbound("feishu:group:oc1"), None)
        .await
        .unwrap();
    server.abort();
    assert_eq!(receipt.status, DeliveryStatus::Delivered);
    assert_eq!(receipt.delivered_text, "a".repeat(250));
    assert_eq!(tokens.load(SeqCst), 2);
    let seen = log.lock().unwrap();
    assert!(seen.len() >= 5);
    assert_eq!(seen.first(), seen.get(1));
    assert_eq!(seen.get(1), seen.get(2));
    let mut ids = std::collections::BTreeSet::new();
    for body in seen.iter().skip(2) {
        assert_eq!(body.get("reply_in_thread"), Some(&Value::Bool(true)));
        assert!(ids.insert(body.get("uuid").and_then(Value::as_str).unwrap()));
        assert!(
            crypto::object(body.get("content").unwrap().as_str().unwrap().as_bytes()).is_some()
        );
    }
    assert_eq!(ids.len(), receipt.message_ids.len());
}

#[tokio::test]
async fn refresh_only_for_tenant_errors_and_only_once() {
    for (status, code, expected) in [
        (StatusCode::UNAUTHORIZED, 0, 2),
        (StatusCode::OK, 99_991_663, 2),
        (StatusCode::OK, 99_991_665, 2),
        (StatusCode::OK, 99_991_664, 1),
        (StatusCode::OK, 99_991_668, 1),
        (StatusCode::FORBIDDEN, 99_991_672, 1),
    ] {
        let (mut ch, _) = setup();
        let calls = Arc::new(AtomicUsize::default());
        let tokens = Arc::new(AtomicUsize::default());
        let requests = calls.clone();
        let issued = tokens.clone();
        let app = Router::new()
            .route(
                "/open-apis/auth/v3/tenant_access_token/internal",
                post(move || async move {
                    issued.fetch_add(1, SeqCst);
                    Json(json!({"code":0,"expire":60,"tenant_access_token":"synthetic"}))
                }),
            )
            .fallback(move || async move {
                requests.fetch_add(1, SeqCst);
                (status, Json(json!({"code":code})))
            });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        ch.endpoint = Endpoint::local(listener.local_addr().unwrap());
        ch.network = ImageFetcher::new().with_allow_loopback_for_test();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        assert!(ch.api("/resource", None).await.is_err());
        server.abort();
        assert_eq!(calls.load(SeqCst), expected);
        assert_eq!(tokens.load(SeqCst), expected);
    }
}

#[tokio::test]
async fn enrichment_requires_admission_vision_and_matching_resources() {
    use solen_core::ports::DeferredEnrichment;
    let (mut ch, _) = setup();
    let mut request = EnrichmentRequest {
        spec: DeferredEnrichment {
            channel: ChannelKind::Feishu,
            conversation_key: ConversationKey::parse("feishu:group:oc1").unwrap(),
            platform_msg_id: "om1".into(),
            quote_message_id: Some("om0".into()),
            image_locators: vec!["img1".into()],
        },
        vision: VisionCapability::Unsupported,
        max_total_media_bytes: 64,
        policy: None,
    };
    assert!(ch.enrich(request.clone(), None).await.is_err());
    ch.receive(signed(BUSINESS, EVENT_SIG)).await.unwrap();
    ch.config.fetch_quote_context = false;
    let no_vision = ch.enrich(request.clone(), None).await.unwrap();
    assert_eq!(no_vision.media_bytes_held, 0);
    assert!(
        matches!(no_vision.image_blocks.first(),Some(ContentBlock::Text{text}) if text.contains("model_no_vision"))
    );
    request.vision = VisionCapability::Supported;
    let mut forged = request.clone();
    forged.spec.image_locators = vec!["other".into()];
    assert!(ch.enrich(forged, None).await.is_err());
    ch.config.fetch_quote_context = true;
    let app=Router::new().route("/open-apis/auth/v3/tenant_access_token/internal",post(||async{Json(json!({"code":0,"expire":60,"tenant_access_token":"synthetic"}))}))
    .route("/open-apis/im/v1/messages/om0",axum::routing::get(||async{Json(json!({"code":0,"data":{"items":[{"message_id":"om0","chat_id":"different","body":{"content":"{\"text\":\"wrong\"}"}}]}}))}))
    .route("/open-apis/im/v1/messages/om1/resources/img1",axum::routing::get(|h:HeaderMap,uri:Uri|async move{assert_eq!(h.get("authorization").unwrap(),"Bearer synthetic");assert_eq!(uri.query(),Some("type=image"));([("content-type","image/gif")],"GIF89a")}));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    ch.endpoint = Endpoint::local(listener.local_addr().unwrap());
    ch.network = ImageFetcher::new().with_allow_loopback_for_test();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let outcome = ch.enrich(request, None).await.unwrap();
    server.abort();
    assert_eq!(outcome.media_bytes_held, 6);
    assert!(matches!(
        outcome.quote,
        Some(ContentBlock::QuoteRef { preview: None, .. })
    ));
    assert!(matches!(
        outcome.image_blocks.first(),
        Some(ContentBlock::Image { .. })
    ));
}
#[tokio::test]
async fn late_waiter_rechecks_deleted_credential_and_hard_expiry() {
    let (ch, f) = setup();
    let go = tokio::sync::Notify::new();
    let mut leader = Box::pin(ch.tokens.get(|_, _| async {
        go.notified().await;
        Ok((SecretValue::new("same"), 500))
    }));
    assert!(futures_util::poll!(&mut leader).is_pending());
    let mut waiter = Box::pin(issue(&ch, 60));
    assert!(futures_util::poll!(&mut waiter).is_pending());
    go.notify_one();
    let generation = leader.await.unwrap().generation;
    assert!(generation > 0);
    *f.secret.lock().unwrap() = None;
    assert!(issue(&ch, 60).await.is_err());
    assert!(
        waiter.await.is_err(),
        "deleted credential waiter returned stale token"
    );

    let (ch, _, clock) = token_time::setup_timed();
    let go = tokio::sync::Notify::new();
    let mut leader = Box::pin(ch.tokens.get(|_, _| async {
        go.notified().await;
        Ok((SecretValue::new("same"), 10))
    }));
    assert!(futures_util::poll!(&mut leader).is_pending());
    let mut waiter = Box::pin(issue(&ch, 60));
    assert!(futures_util::poll!(&mut waiter).is_pending());
    go.notify_one();
    let generation = leader.await.unwrap().generation;
    clock.0.fetch_add(11, SeqCst);
    let late = waiter.await;
    assert!(!matches!(late, Ok(ref token) if token.generation == generation));
    assert!(late.is_ok(), "expired waiter re-elects a fresh token");
}
#[test]
fn post_image_cap_honors_configured_limit_up_to_eight() {
    let nodes: Vec<Value> = (0..8)
        .map(|i| json!({"tag":"img","image_key":format!("img{i}")}))
        .collect();
    let event = json!({
        "header":{"event_type":"im.message.receive_v1","event_id":"ev1"},
        "event":{
            "sender":{"sender_type":"user","sender_id":{"open_id":"ou1"}},
            "message":{
                "chat_type":"p2p",
                "message_id":"om1",
                "chat_id":"oc1",
                "message_type":"post",
                "content":json!({"zh_cn":{"content":[[],nodes]}}).to_string()
            }
        }
    });
    let (req8, _) = protocol::inbound(&event, None, 8).unwrap();
    assert_eq!(
        req8.enrichment.unwrap().image_locators.len(),
        8,
        "configured cap 8 must not be clamped to 5"
    );
    let (req5, _) = protocol::inbound(&event, None, 5).unwrap();
    assert_eq!(req5.enrichment.unwrap().image_locators.len(), 5);
}

#[derive(Default)]
struct CountingPlatform {
    quotes: AtomicUsize,
    images: AtomicUsize,
}
impl ImageFetchPort for CountingPlatform {
    fn fetch_image<'a>(
        &'a self,
        _url: &'a str,
        _limit: usize,
    ) -> BoxFuture<'a, Result<BoundedImage, ImageFetchError>> {
        Box::pin(async { Err(ImageFetchError::UnsupportedMime) })
    }
    fn fetch_image_with_bearer<'a>(
        &'a self,
        _url: &'a str,
        _origin: &'a str,
        _token: &'a SecretValue,
        _limit: usize,
        _cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<BoundedImage, ImageFetchError>> {
        Box::pin(async move {
            self.images.fetch_add(1, SeqCst);
            Ok(
                BoundedImage::new("image/png", b"\x89PNG\r\n\x1a\nfixture".to_vec())
                    .expect("image"),
            )
        })
    }
}
impl SyntheticApi for CountingPlatform {
    fn respond<'a>(
        &'a self,
        path: &'a str,
        _body: Option<&'a Value>,
        _token: Option<&'a SecretValue>,
    ) -> BoxFuture<'a, Result<(http::StatusCode, Value), SolenError>> {
        Box::pin(async move {
            if path.ends_with("/tenant_access_token/internal") {
                return Ok((
                    http::StatusCode::OK,
                    json!({"code":0,"tenant_access_token":"synthetic","expire":600}),
                ));
            }
            assert_eq!(path, "/open-apis/im/v1/messages/om0");
            self.quotes.fetch_add(1, SeqCst);
            Ok((
                http::StatusCode::OK,
                json!({"code":0,"data":{"items":[{"message_id":"om0","chat_id":"oc1","body":{"content":"{\"text\":\"quote\"}"}}]}}),
            ))
        })
    }
}
#[derive(Debug)]
struct SwitchPolicy {
    calls: AtomicUsize,
    allow: usize,
}
impl EnrichmentPolicyPort for SwitchPolicy {
    fn is_current(&self) -> BoxFuture<'_, Result<bool, SolenError>> {
        Box::pin(async move { Ok(self.calls.fetch_add(1, SeqCst) < self.allow) })
    }
}
#[tokio::test]
async fn enrichment_rechecks_policy_before_each_quote_and_image_fetch() {
    use solen_core::ports::DeferredEnrichment;
    for (allow, expected_images) in [(2usize, 1usize), (1usize, 0usize)] {
        let (mut ch, _) = setup();
        ch.receive(signed(BUSINESS, EVENT_SIG))
            .await
            .expect("admitted");
        ch.config.fetch_quote_context = true;
        let platform = Arc::new(CountingPlatform::default());
        ch.use_synthetic_api(platform.clone());
        let policy = Arc::new(SwitchPolicy {
            calls: AtomicUsize::default(),
            allow,
        });
        let request = EnrichmentRequest {
            spec: DeferredEnrichment {
                channel: ChannelKind::Feishu,
                conversation_key: ConversationKey::parse("feishu:group:oc1").expect("key"),
                platform_msg_id: "om1".into(),
                quote_message_id: Some("om0".into()),
                image_locators: vec!["img1".into()],
            },
            vision: VisionCapability::Supported,
            max_total_media_bytes: 64,
            policy: Some(policy.clone()),
        };
        let result = ch.enrich(request, None).await;
        assert_eq!(
            policy.calls.load(SeqCst),
            2,
            "quote and image fetches must each recheck policy"
        );
        assert_eq!(platform.quotes.load(SeqCst), 1);
        assert_eq!(platform.images.load(SeqCst), expected_images);
        if allow == 1 {
            assert!(matches!(result, Err(SolenError::Cancelled { .. })));
        } else {
            assert!(result.is_ok());
        }
    }
}
#[derive(Debug)]
struct PolicyGate {
    allow: std::sync::atomic::AtomicBool,
    checks: AtomicUsize,
}
impl PolicyGate {
    fn new() -> Self {
        Self {
            allow: std::sync::atomic::AtomicBool::new(true),
            checks: AtomicUsize::default(),
        }
    }
    fn set(&self, allow: PolicyState) {
        self.allow
            .store(matches!(allow, PolicyState::Current), SeqCst);
    }
}
#[derive(Clone, Copy)]
enum PolicyState {
    Current,
    Stale,
}
impl EnrichmentPolicyPort for PolicyGate {
    fn is_current(&self) -> BoxFuture<'_, Result<bool, SolenError>> {
        Box::pin(async move {
            self.checks.fetch_add(1, SeqCst);
            Ok(self.allow.load(SeqCst))
        })
    }
}
struct TokenGatePlatform {
    mode: &'static str,
    policy: Arc<PolicyGate>,
    hits: tokio::sync::Notify,
    go: tokio::sync::Notify,
    tokens: AtomicUsize,
    quotes: AtomicUsize,
    images: AtomicUsize,
}
impl TokenGatePlatform {
    fn new(mode: &'static str, policy: Arc<PolicyGate>) -> Self {
        Self {
            mode,
            policy,
            hits: tokio::sync::Notify::new(),
            go: tokio::sync::Notify::new(),
            tokens: AtomicUsize::default(),
            quotes: AtomicUsize::default(),
            images: AtomicUsize::default(),
        }
    }
}
impl ImageFetchPort for TokenGatePlatform {
    fn fetch_image<'a>(
        &'a self,
        _url: &'a str,
        _limit: usize,
    ) -> BoxFuture<'a, Result<BoundedImage, ImageFetchError>> {
        Box::pin(async { Err(ImageFetchError::UnsupportedMime) })
    }
    fn fetch_image_with_bearer<'a>(
        &'a self,
        _url: &'a str,
        _origin: &'a str,
        _token: &'a SecretValue,
        _limit: usize,
        _cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<BoundedImage, ImageFetchError>> {
        Box::pin(async move {
            let attempt = self.images.fetch_add(1, SeqCst);
            if self.mode == "retry" && attempt == 0 {
                self.hits.notify_one();
                self.go.notified().await;
                return Err(ImageFetchError::HttpStatus { status: 401 });
            }
            Ok(
                BoundedImage::new("image/png", b"\x89PNG\r\n\x1a\nfixture".to_vec())
                    .expect("image"),
            )
        })
    }
}
impl SyntheticApi for TokenGatePlatform {
    fn respond<'a>(
        &'a self,
        path: &'a str,
        _body: Option<&'a Value>,
        _token: Option<&'a SecretValue>,
    ) -> BoxFuture<'a, Result<(http::StatusCode, Value), SolenError>> {
        Box::pin(async move {
            if path.ends_with("/tenant_access_token/internal") {
                let token_call = self.tokens.fetch_add(1, SeqCst);
                if self.mode == "cold" && token_call == 0 {
                    self.hits.notify_one();
                    self.go.notified().await;
                }
                return Ok((
                    http::StatusCode::OK,
                    json!({"code":0,"tenant_access_token":"synthetic","expire":600}),
                ));
            }
            let quote_call = self.quotes.fetch_add(1, SeqCst);
            if matches!(self.mode, "quote401" | "quote401only") && quote_call == 0 {
                if self.mode == "quote401" {
                    self.policy.set(PolicyState::Stale);
                }
                return Ok((http::StatusCode::UNAUTHORIZED, Value::Null));
            }
            Ok((
                http::StatusCode::OK,
                json!({"code":0,"data":{"items":[{"message_id":"om0","chat_id":"oc1","body":{"content":"{\"text\":\"quote\"}"}}]}}),
            ))
        })
    }
}
async fn gated_channel(platform: Arc<TokenGatePlatform>, quote: QuoteFetch) -> FeishuChannel {
    let (mut ch, _) = setup();
    ch.receive(signed(BUSINESS, EVENT_SIG))
        .await
        .expect("admitted");
    ch.config.fetch_quote_context = matches!(quote, QuoteFetch::On);
    ch.use_synthetic_api(platform);
    ch
}
#[derive(Clone, Copy)]
enum QuoteFetch {
    Off,
    On,
}
fn gated_request(policy: Arc<PolicyGate>, images: &[&str]) -> EnrichmentRequest {
    use solen_core::ports::DeferredEnrichment;
    EnrichmentRequest {
        spec: DeferredEnrichment {
            channel: ChannelKind::Feishu,
            conversation_key: ConversationKey::parse("feishu:group:oc1").expect("key"),
            platform_msg_id: "om1".into(),
            quote_message_id: Some("om0".into()),
            image_locators: images.iter().map(|key| (*key).to_owned()).collect(),
        },
        vision: VisionCapability::Supported,
        max_total_media_bytes: 64,
        policy: Some(policy),
    }
}
#[tokio::test]
async fn cold_token_wait_rechecks_policy_before_first_image_download() {
    let policy = Arc::new(PolicyGate::new());
    let platform = Arc::new(TokenGatePlatform::new("cold", policy.clone()));
    let ch = gated_channel(platform.clone(), QuoteFetch::Off).await;
    let request = gated_request(policy.clone(), &["img1"]);
    let release = async {
        tokio::time::timeout(Duration::from_secs(1), platform.hits.notified())
            .await
            .expect("token wait");
        assert_eq!(platform.images.load(SeqCst), 0);
        policy.set(PolicyState::Stale);
        platform.go.notify_one();
    };
    let (result, ()) = tokio::join!(ch.enrich(request, None), release);
    assert!(matches!(result, Err(SolenError::Cancelled { .. })));
    assert_eq!(platform.tokens.load(SeqCst), 1);
    assert_eq!(platform.images.load(SeqCst), 0);
    assert_eq!(policy.checks.load(SeqCst), 1);
}
#[tokio::test]
async fn retry_after_401_rechecks_policy_before_second_download() {
    for allow_after in [PolicyState::Stale, PolicyState::Current] {
        let policy = Arc::new(PolicyGate::new());
        let platform = Arc::new(TokenGatePlatform::new("retry", policy.clone()));
        let ch = gated_channel(platform.clone(), QuoteFetch::Off).await;
        let request = gated_request(policy.clone(), &["img1"]);
        let release = async {
            tokio::time::timeout(Duration::from_secs(1), platform.hits.notified())
                .await
                .expect("first download");
            assert_eq!(platform.images.load(SeqCst), 1);
            policy.set(allow_after);
            platform.go.notify_one();
        };
        let (result, ()) = tokio::join!(ch.enrich(request, None), release);
        assert_eq!(platform.tokens.load(SeqCst), 2);
        assert_eq!(policy.checks.load(SeqCst), 2);
        if matches!(allow_after, PolicyState::Current) {
            let outcome = result.expect("second download succeeds");
            assert!(matches!(
                outcome.image_blocks.first(),
                Some(ContentBlock::Image { .. })
            ));
            assert_eq!(platform.images.load(SeqCst), 2);
        } else {
            assert!(matches!(result, Err(SolenError::Cancelled { .. })));
            assert_eq!(platform.images.load(SeqCst), 1);
        }
    }
}
#[tokio::test]
async fn quote_retry_rechecks_policy_before_second_http_attempt() {
    for (mode, expect_quote) in [("quote401", false), ("quote401only", true)] {
        let policy = Arc::new(PolicyGate::new());
        let platform = Arc::new(TokenGatePlatform::new(mode, policy.clone()));
        let ch = gated_channel(platform.clone(), QuoteFetch::On).await;
        let request = gated_request(policy.clone(), &[]);
        let result = ch.enrich(request, None).await;
        assert_eq!(platform.tokens.load(SeqCst), 2, "mode={mode}");
        assert_eq!(platform.images.load(SeqCst), 0, "mode={mode}");
        if expect_quote {
            let outcome = result.expect("retry quote succeeds");
            assert!(outcome.quote.is_some());
            assert_eq!(platform.quotes.load(SeqCst), 2, "mode={mode}");
            assert_eq!(policy.checks.load(SeqCst), 2, "mode={mode}");
        } else {
            assert!(matches!(result, Err(SolenError::Cancelled { .. })));
            assert_eq!(platform.quotes.load(SeqCst), 1, "mode={mode}");
            assert_eq!(policy.checks.load(SeqCst), 2, "mode={mode}");
        }
    }
}

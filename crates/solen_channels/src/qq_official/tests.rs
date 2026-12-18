//! Independent signature fixtures and isolated loopback wire tests.
use super::*;
use super::{delivery::Outcome, passive_seq::Reserve, protocol::Response};
use aws_lc_rs::signature::KeyPair;
use axum::{
    Json, Router,
    http::{HeaderMap, StatusCode, Uri},
    routing::post,
};
use serde_json::json;
use solen_core::{
    channel::ConversationKey,
    ports::{
        ChannelOutboundPort, DeliveryStatus, InboundAdmissionOutcome as Admission, InboundMessage,
        OutboundMessage, RevocationStore, SecretValue, WebhookAdmissionRequest,
    },
};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering::SeqCst},
    },
};
use tokio::{net::TcpListener, sync::Barrier};

const NOW: i64 = 1_700_000_000;
const DM: &str = "official:dm:u";
const GROUP: &str = "official:group:g";
const SIGNATURE: &str = "3f94fbddc90d08bd2f7500c179c60e3e7c202991feeb4226b698c3537aab52e48b827bc5e1caec0f1f6a092418e2084b5e81e21e708d41c0bd3ac0d38187d000";
// Node crypto PKCS#8 Ed25519, independent of the AWS-LC implementation.
#[test]
fn independent_vectors() {
    for (secret, public, signature) in [
        (
            "abc",
            "204aaed5e86cd99a149c0d51d033261996cdbd67a2becb24dfaa43a4828181e8",
            SIGNATURE,
        ),
        (
            "0123456789abcdef0123456789abcdef",
            "23bc54912c1e6e92c4a86825c867e27ffdc555bffbd4244f17a26abfffee965d",
            "f05eb05f1ab40a6421748d6dad43795d2a24b85539472a6d927bf0de35b220d1c18180ad3096c68ab767a786c9251702129823fbb705641b06fd96c18b746702",
        ),
        (
            "abcdefghijklmnopqrstuvwxyz0123456789",
            "77bd8ef0bf4d9423f3681b01f8b5b4cfdf0ee69fb356a7762589f1b65cdcab63",
            "3c6a366505384f0456101edf65369113e3e2aefb857479909141ab657ad057aa1fb898c9fa201360832f5d127bf5b59ca77731f426dbe52cdef38b1d158f3f0c",
        ),
    ] {
        let pair = crypto::key(secret).unwrap();
        assert_eq!(hex::encode(pair.public_key().as_ref()), public);
        assert_eq!(
            hex::encode(pair.try_sign(b"123456sample").unwrap().as_ref()),
            signature
        );
        assert!(
            crypto::verify(
                request(b"sample", signature, "123456"),
                "app",
                secret,
                123_456,
                300
            )
            .is_some()
        );
    }
    for s in ["", " \n\t"] {
        assert!(crypto::key(s).is_none());
    }
}
struct Fixture {
    now: AtomicI64,
    secret: Mutex<String>,
    outcomes: Mutex<VecDeque<Admission>>,
    messages: Mutex<Vec<InboundMessage>>,
    images: Mutex<Vec<String>>,
    revocations: Mutex<BTreeMap<String, i64>>,
    revocation_load_fail: AtomicBool,
    revocation_persist_fail: AtomicBool,
    revocation_block: AtomicBool,
    revocation_entered: tokio::sync::Notify,
    revocation_release: tokio::sync::Notify,
}
impl Fixture {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            now: AtomicI64::new(NOW),
            secret: Mutex::new("abc".into()),
            outcomes: Mutex::default(),
            messages: Mutex::default(),
            images: Mutex::default(),
            revocations: Mutex::default(),
            revocation_load_fail: AtomicBool::new(false),
            revocation_persist_fail: AtomicBool::new(false),
            revocation_block: AtomicBool::new(false),
            revocation_entered: tokio::sync::Notify::new(),
            revocation_release: tokio::sync::Notify::new(),
        })
    }
}
fn storage_error() -> SolenError {
    SolenError::Transient {
        component: "channels",
        detail: "revocation_store_unavailable".into(),
    }
}
impl RevocationStore for Fixture {
    fn load_revocations(&self) -> BoxFuture<'_, Result<Vec<(String, i64)>, SolenError>> {
        Box::pin(async move {
            if self.revocation_load_fail.load(SeqCst) {
                return Err(storage_error());
            }
            Ok(self
                .revocations
                .lock()
                .unwrap()
                .iter()
                .map(|(key, event)| (key.clone(), *event))
                .collect())
        })
    }
    fn advance_revocation<'a>(
        &'a self,
        conversation_key: &'a str,
        event_unix: i64,
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async move {
            if self.revocation_block.load(SeqCst) {
                self.revocation_entered.notify_one();
                self.revocation_release.notified().await;
            }
            if self.revocation_persist_fail.load(SeqCst) {
                return Err(storage_error());
            }
            let mut watermarks = self.revocations.lock().unwrap();
            let entry = watermarks
                .entry(conversation_key.to_owned())
                .or_insert(i64::MIN);
            *entry = (*entry).max(event_unix);
            Ok(())
        })
    }
}
impl TimeSource for Fixture {
    fn now(&self) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::from_timestamp(self.now.load(SeqCst), 0).unwrap()
    }
}
impl SecretStore for Fixture {
    fn resolve<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Option<SecretValue>, SolenError>> {
        Box::pin(async move { Ok(Some(SecretValue::new(self.secret.lock().unwrap().clone()))) })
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
        Box::pin(async { Err(failed()) })
    }
    fn admit_webhook(
        &self,
        r: WebhookAdmissionRequest,
    ) -> BoxFuture<'_, Result<Admission, SolenError>> {
        Box::pin(async move {
            let mid = r.message.platform_msg_id.as_deref().unwrap();
            assert_eq!(
                r.dedup_keys,
                [format!("msg:{mid}"), format!("event:ev-{mid}")]
            );
            assert_eq!(r.message.event_id, format!("msg:{mid}"));
            assert!(r.message.mentions_bot);
            if let Some(spec) = r.enrichment {
                *self.images.lock().unwrap() = spec.image_locators;
            }
            self.messages.lock().unwrap().push(r.message);
            let result = self
                .outcomes
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Admission::Accepted);
            if result == Admission::Accepted {
                r.on_admitted.unwrap().on_admitted();
            }
            Ok(result)
        })
    }
}
fn channel(f: &Arc<Fixture>) -> QqOfficialChannel {
    let deps = QqOfficialDeps {
        secrets: f.clone(),
        clock: f.clone(),
        ingress: f.clone(),
        images: Arc::new(ImageFetcher::new()),
        budget: GlobalMediaBudget::default(),
        revocations: f.clone(),
    };
    let config = QqOfficialConfig {
        app_id: Some("app".into()),
        client_secret_ref: Some("synthetic".into()),
        max_outbound_chars: 100,
        ..Default::default()
    };
    QqOfficialChannel::new(config, deps).unwrap()
}
fn setup() -> (QqOfficialChannel, Arc<Fixture>) {
    let f = Fixture::new();
    (channel(&f), f)
}
pub(super) fn test_channel() -> QqOfficialChannel {
    setup().0
}
fn request<'a>(body: &'a [u8], signature: &'a str, timestamp: &'a str) -> WebhookRequest<'a> {
    WebhookRequest {
        body,
        signature: Some(signature),
        timestamp: Some(timestamp),
        nonce: None,
        auxiliary: Some("app"),
    }
}
fn sign(body: &[u8], ts: &str) -> String {
    hex::encode(
        crypto::key("abc")
            .unwrap()
            .try_sign(&[ts.as_bytes(), body].concat())
            .unwrap()
            .as_ref(),
    )
}
async fn call(ch: &QqOfficialChannel, v: &Value) -> WebhookResponse {
    let body = serde_json::to_vec(v).unwrap();
    let ts = ch.now().to_string();
    let sig = sign(&body, &ts);
    ch.handle_webhook(request(&body, &sig, &ts)).await.unwrap()
}
async fn ack(ch: &QqOfficialChannel, v: &Value, d: u8) {
    let r = call(ch, v).await;
    assert_eq!(r.status, Status::Ok);
    assert_eq!(
        serde_json::from_str::<Value>(&r.body).unwrap(),
        json!({"op":12,"d":d})
    );
}
fn event(key: &str, id: &str, time: i64) -> Value {
    let t = if key == DM {
        "C2C_MESSAGE_CREATE"
    } else {
        "GROUP_AT_MESSAGE_CREATE"
    };
    let ts = chrono::DateTime::from_timestamp(time, 0)
        .unwrap()
        .to_rfc3339();
    json!({"op":0,"id":format!("ev-{id}"),"t":t,"d":{"id":id,"timestamp":ts,"author":{"user_openid":"u","member_openid":"m"},"group_openid":"g","content":"sample","message_scene":{"ext":"msg_idx=1"}}})
}
#[tokio::test]
async fn challenge_authentication_precedes_parsing() {
    let (ch, f) = setup();
    let body = br#"{"op":13,"d":{"plain_token":"sample","event_ts":"123456"}}"#;
    let sig = sign(body, "1700000000");
    let r = request(body, &sig, "1700000000");
    let reply = ch.handle_webhook(r).await.unwrap();
    assert_eq!(reply.status, Status::Ok);
    assert_eq!(
        serde_json::from_str::<Value>(&reply.body).unwrap(),
        json!({"plain_token":"sample","signature":SIGNATURE})
    );
    let noncanonical = format!("{}{}", sig.get(..64).unwrap(), "ff".repeat(32));
    for invalid in [
        WebhookRequest {
            signature: None,
            timestamp: None,
            auxiliary: None,
            ..r
        },
        WebhookRequest {
            signature: None,
            ..r
        },
        WebhookRequest {
            timestamp: None,
            ..r
        },
        WebhookRequest {
            timestamp: Some("+1700000000"),
            ..r
        },
        WebhookRequest {
            auxiliary: Some("wrong"),
            ..r
        },
        WebhookRequest { body: b"{", ..r },
        WebhookRequest {
            signature: Some(&"a".repeat(126)),
            ..r
        },
        WebhookRequest {
            signature: Some(&"0".repeat(130)),
            ..r
        },
        WebhookRequest {
            signature: Some(&"g".repeat(128)),
            ..r
        },
        WebhookRequest {
            signature: Some(&noncanonical),
            ..r
        },
    ] {
        let res = ch.handle_webhook(invalid).await.unwrap();
        assert_eq!(res.status, Status::Unauthorized);
        assert_eq!(res.body, r#"{"error":"unauthorized"}"#);
    }
    f.now.fetch_add(300, SeqCst);
    assert!(
        ch.receive(WebhookRequest {
            auxiliary: None,
            ..r
        })
        .await
        .is_ok()
    );
    f.now.fetch_add(1, SeqCst);
    assert_eq!(ch.receive(r).await, Err(Status::Unauthorized));
    f.now.store(NOW, SeqCst);
    *f.secret.lock().unwrap() = " ".into();
    assert_eq!(ch.receive(r).await, Err(Status::Unauthorized));
    assert!(f.messages.lock().unwrap().is_empty());
}
#[tokio::test]
async fn challenge_fields_and_unsupported_ops() {
    let (ch, _) = setup();
    for ts in [
        json!(123),
        json!(""),
        json!("+34"),
        json!("１２"),
        json!("0".repeat(33)),
    ] {
        assert_eq!(
            call(
                &ch,
                &json!({"op":13,"d":{"event_ts":ts,"plain_token":"sample"}})
            )
            .await
            .status,
            Status::BadRequest
        );
    }
    for token in ["", "a\n", &"a".repeat(257)] {
        assert_eq!(
            call(
                &ch,
                &json!({"op":13,"d":{"event_ts":"1","plain_token":token}})
            )
            .await
            .status,
            Status::BadRequest
        );
    }
    for op in [1, 12, 999] {
        let r = call(&ch, &json!({"op":op})).await;
        assert_eq!(r.status, Status::BadRequest);
        assert_eq!(r.body, r#"{"error":"unsupported_opcode"}"#);
    }
}
#[tokio::test]
async fn event_deadlines_clock_skew_and_quota() {
    for (key, max) in [(DM, 4), (GROUP, 5)] {
        let (ch, f) = setup();
        ack(&ch, &event(key, "expired", NOW - 3600), 0).await;
        assert_eq!(
            call(&ch, &event(key, "future", NOW + 301)).await.status,
            Status::BadRequest
        );
        let mut bad = event(key, "bad", NOW);
        *bad.pointer_mut("/d/timestamp").unwrap() = json!(NOW);
        assert_eq!(call(&ch, &bad).await.status, Status::BadRequest);
        assert!(f.messages.lock().unwrap().is_empty());
        ack(&ch, &event(key, "one", NOW - 3599), 0).await;
        let s = ch.tracker.slot(&ch.key(key, "one")).unwrap();
        assert!(s.check(NOW, None).is_ok());
        assert!(s.check(NOW + 1, None).is_err());
        assert_eq!(s.send.lock().await.remaining().unwrap(), max);
        ack(&ch, &event(key, "future", NOW + 300), 0).await;
        assert_eq!(f.messages.lock().unwrap().len(), 2);
    }
    let (mut ch, f) = setup();
    ch.config.group_passive_window_secs = 60;
    ack(&ch, &event(GROUP, "short", NOW - 60), 0).await;
    ack(&ch, &event(DM, "long", NOW - 60), 0).await;
    assert_eq!(f.messages.lock().unwrap().len(), 1);
}
#[tokio::test]
async fn admission_only_once_ext_does_not_extend() {
    let (ch, f) = setup();
    let mut v = event(DM, "m", NOW - 3599);
    f.outcomes.lock().unwrap().extend([
        Admission::Busy { reason: "full" },
        Admission::Duplicate,
        Admission::Ignored { reason: "ignored" },
        Admission::Closing,
    ]);
    for d in [1, 0, 0] {
        ack(&ch, &v, d).await;
        assert!(ch.tracker.slot(&ch.key(DM, "m")).is_err());
    }
    assert_eq!(call(&ch, &v).await.status, Status::ServiceUnavailable);
    ack(&ch, &v, 0).await;
    let s = ch.tracker.slot(&ch.key(DM, "m")).unwrap();
    assert_eq!(s.send.lock().await.issue().unwrap(), 1);
    v = event(DM, "m", NOW);
    *v.pointer_mut("/d/message_scene/ext").unwrap() = json!("msg_idx=changed");
    ack(&ch, &v, 0).await;
    let later = ch.tracker.slot(&ch.key(DM, "m")).unwrap();
    assert_eq!(later.send.lock().await.remaining().unwrap(), 3);
    assert!(later.check(NOW + 1, None).is_err());
    assert!(ch.tracker.slot(&ch.key(GROUP, "m")).is_err());
}
#[tokio::test]
async fn bounded_capacity_and_pending_commit() {
    let (ch, f) = setup();
    let t = &ch.tracker;
    let Reserve::Ready(pending) = t.reserve(ch.key(DM, "pending"), NOW, NOW + 60, 4, NOW) else {
        panic!()
    };
    assert!(t.slot(&ch.key(DM, "pending")).is_err());
    for i in 0..4095 {
        let Reserve::Ready(h) = t.reserve(
            ch.key(DM, &i.to_string()),
            NOW,
            if i == 0 { NOW + 1 } else { NOW + 60 },
            4,
            NOW,
        ) else {
            panic!()
        };
        h.on_admitted();
    }
    let held = t.slot(&ch.key(DM, "0")).unwrap();
    ack(&ch, &event(DM, "new", NOW), 1).await;
    pending.on_admitted();
    pending.on_admitted();
    f.now.fetch_add(1, SeqCst);
    ack(&ch, &event(DM, "new", NOW), 1).await;
    drop(held);
    ack(&ch, &event(DM, "new", NOW), 0).await;
    for id in ["1", "pending", "new"] {
        assert!(t.slot(&ch.key(DM, id)).is_ok());
    }
    assert_eq!(f.messages.lock().unwrap().len(), 1);
}
#[tokio::test]
async fn revoke_fences_active_and_pending_without_reopening() {
    for (key, kind) in [(GROUP, "GROUP_DEL_ROBOT"), (DM, "FRIEND_DEL")] {
        let (ch, f) = setup();
        ack(&ch, &event(key, "first", NOW - 5), 0).await;
        let Reserve::Ready(p) = ch
            .tracker
            .reserve(ch.key(key, "pending"), NOW, NOW + 60, 4, NOW)
        else {
            panic!()
        };
        for time in [NOW, NOW - 1] {
            ack(
                &ch,
                &json!({"op":0,"t":kind,"d":{"group_openid":"g","openid":"u","timestamp":time}}),
                0,
            )
            .await;
        }
        p.on_admitted();
        assert!(ch.tracker.slot(&ch.key(key, "pending")).is_err());
        assert!(
            ch.tracker
                .slot(&ch.key(key, "first"))
                .unwrap()
                .check(NOW, None)
                .is_err()
        );
        ack(&ch, &event(key, "old", NOW), 0).await;
        ack(&ch, &event(key, "new", NOW + 1), 0).await;
        for t in [
            "GROUP_ADD_ROBOT",
            "FRIEND_ADD",
            "C2C_MSG_REJECT",
            "GROUP_MSG_RECEIVE",
            "MESSAGE_CREATE",
        ] {
            ack(&ch, &json!({"op":0,"t":t}), 0).await;
        }
        assert_eq!(f.messages.lock().unwrap().len(), 2);
    }
}
#[tokio::test]
async fn validated_segments_and_deferred_attachments() {
    let (ch, f) = setup();
    for id in [
        "",
        ".",
        "..",
        "a/b",
        "a\\b",
        "a?b",
        "a#b",
        "%2f",
        "a:b",
        "a b",
        "x\n",
        &"a".repeat(129),
    ] {
        assert!(protocol::target(&ch.api, &format!("official:dm:{id}")).is_err());
        let mut v = event(DM, "x", NOW);
        *v.pointer_mut("/d/author/user_openid").unwrap() = json!(id);
        assert_eq!(call(&ch, &v).await.status, Status::BadRequest);
    }
    assert_eq!(
        protocol::target(&ch.api, "official:group:测试")
            .unwrap()
            .path(),
        "/v2/groups/%E6%B5%8B%E8%AF%95/messages"
    );
    let mut v = event(DM, "one", NOW);
    let mut a = vec![
        json!({"content_type":"image/png","url":"file:///missing"}),
        json!({"content_type":"audio/mpeg"}),
    ];
    a.extend(vec![
        json!({"content_type":"image/png","url":"https://example.com/a"});
        20
    ]);
    v.pointer_mut("/d")
        .unwrap()
        .as_object_mut()
        .unwrap()
        .insert("attachments".into(), json!(a));
    ack(&ch, &v, 0).await;
    assert_eq!(f.images.lock().unwrap().len(), 4);
    assert!(!format!("{:?}", f.messages.lock().unwrap()).contains("msg_idx"));
}
fn response(status: u16, body: Value) -> Response {
    Response {
        status,
        body,
        delay: 1,
    }
}
#[test]
fn token_and_endpoint_contract() {
    let (ch, _) = setup();
    assert_eq!(
        ch.auth.base(),
        "https://api.bot.qq.com/app/getAppAccessToken"
    );
    assert_eq!(ch.api.base(), "https://api.bot.qq.com");
    let mut cfg = ch.config;
    cfg.sandbox = true;
    assert_eq!(
        protocol::endpoints(&cfg).unwrap().1.base(),
        "https://sandbox.api.sgroup.qq.com"
    );
    for ttl in [json!(7200), json!("7200")] {
        assert_eq!(
            response(200, json!({"expires_in":ttl,"access_token":"synthetic"}))
                .issued()
                .unwrap()
                .1,
            7200
        );
    }
    for ttl in [
        json!(0),
        json!(-1),
        json!(1.5),
        json!("0"),
        json!("+1"),
        json!("１"),
        json!("18446744073709551616"),
    ] {
        assert!(
            response(200, json!({"expires_in":ttl,"access_token":"synthetic"}))
                .issued()
                .is_err()
        );
    }
    for (status, code) in [(200, 1), (401, 0)] {
        assert!(
            response(
                status,
                json!({"code":code,"expires_in":"7200","access_token":"synthetic"})
            )
            .issued()
            .is_err()
        );
    }
}
#[test]
fn receipt_code_matrix() {
    for (code, reason) in [
        (40_054_005, "duplicate_msg_seq"),
        (40_054_007, "message_too_long"),
        (40_054_018, "message_too_long"),
        (40_054_010, "link_rejected"),
        (304_003, "link_rejected"),
        (40_034_100, "proactive_rate_limit"),
        (11_253, "message_rejected"),
        (304_004, "message_rejected"),
        (304_064, "message_rejected"),
        (40_034_105, "message_rejected"),
    ] {
        for s in [400, 403, 429] {
            assert!(
                matches!(response(s,json!({"err_code":code})).classify(),Outcome::Rejected(r) if r==reason)
            );
        }
    }
    assert!(matches!(
        response(403, json!({})).classify(),
        Outcome::Rejected(_)
    ));
    assert!(matches!(
        response(400, json!({"code":40_034_128})).classify(),
        Outcome::Exhausted
    ));
    for code in [304_036, 40_034_127] {
        assert!(matches!(
            response(403, json!({"code":code})).classify(),
            Outcome::Format
        ));
    }
    for body in [
        json!({}),
        json!({"id":" "}),
        json!({"id":"x","err_code":1}),
        json!({"code":11_244}),
        json!({"code":"0","id":"x"}),
    ] {
        assert!(matches!(response(200, body).classify(), Outcome::Unknown));
    }
    assert!(matches!(
        response(429, json!({})).classify(),
        Outcome::Backoff
    ));
    assert!(matches!(
        response(502, json!({})).classify(),
        Outcome::Unknown
    ));
}
#[derive(Default)]
struct Wire {
    requests: Mutex<Vec<Value>>,
    tokens: AtomicUsize,
    replies: Mutex<VecDeque<(u16, Value)>>,
    gate: Option<Barrier>,
}
async fn mock(ch: &mut QqOfficialChannel, w: Arc<Wire>) -> tokio::task::JoinHandle<()> {
    let auth = w.clone();
    let app = Router::new()
        .route(
            "/",
            post(move |Json(body): Json<Value>| async move {
                assert_eq!(body, json!({"appId":"app","clientSecret":"abc"}));
                auth.tokens.fetch_add(1, SeqCst);
                Json(json!({"access_token":"synthetic","expires_in":"7200"}))
            }),
        )
        .fallback(
            move |headers: HeaderMap, uri: Uri, Json(body): Json<Value>| {
                let w = w.clone();
                async move {
                    assert_eq!(headers.get("authorization").unwrap(), "QQBot synthetic");
                    assert_eq!(uri.path(), "/v2/users/u/messages");
                    w.requests.lock().unwrap().push(body.clone());
                    if let Some(gate) = &w.gate
                        && body.get("msg_seq") == Some(&json!(1))
                    {
                        gate.wait().await;
                    }
                    let (status, v) = w
                        .replies
                        .lock()
                        .unwrap()
                        .pop_front()
                        .unwrap_or((200, json!({"id":"sent"})));
                    (
                        StatusCode::from_u16(status).unwrap(),
                        [("retry-after", "0")],
                        Json(v),
                    )
                }
            },
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    ch.auth = Endpoint::local(addr);
    ch.api = Endpoint::local(addr);
    ch.network = ImageFetcher::new().with_allow_loopback_for_test();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    })
}
fn msg(id: &str, text: &str) -> OutboundMessage {
    OutboundMessage {
        conversation_key: ConversationKey::parse(DM).unwrap(),
        reply_to_message_id: Some(id.into()),
        blocks: vec![ContentBlock::Text { text: text.into() }],
    }
}
async fn prepared(
    replies: Vec<(u16, Value)>,
) -> (QqOfficialChannel, Arc<Wire>, tokio::task::JoinHandle<()>) {
    let (mut ch, _) = setup();
    ch.config.enable_markdown = true;
    ack(&ch, &event(DM, "a", NOW), 0).await;
    let w = Arc::new(Wire {
        replies: Mutex::new(replies.into()),
        ..Default::default()
    });
    let server = mock(&mut ch, w.clone()).await;
    (ch, w, server)
}
#[tokio::test]
async fn per_trigger_serialization_and_independent_progress() {
    let (mut ch, _) = setup();
    for id in ["a", "b"] {
        ack(&ch, &event(DM, id, NOW), 0).await;
    }
    let w = Arc::new(Wire {
        gate: Some(Barrier::new(2)),
        ..Default::default()
    });
    let server = mock(&mut ch, w.clone()).await;
    let first = msg("a", &"x".repeat(150));
    let independent = msg("b", "second");
    let other = msg("a", "last");
    let (r, same_key, other_key) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(biased;
            ch.send_with_receipt(&first, None),
            ch.send_with_receipt(&other, None),
            ch.send_with_receipt(&independent, None)
        )
    })
    .await
    .unwrap();
    server.abort();
    assert_eq!(r.unwrap().message_ids.len(), 2);
    assert!(same_key.is_ok() && other_key.is_ok());
    let records = w.requests.lock().unwrap();
    let a: Vec<_> = records
        .iter()
        .filter(|v| v.get("msg_id") == Some(&json!("a")))
        .collect();
    assert_eq!(
        a.iter()
            .filter_map(|v| v.get("msg_seq"))
            .collect::<Vec<_>>(),
        [&json!(1), &json!(2), &json!(3)]
    );
    assert_eq!(a.last().unwrap().get("content"), Some(&json!("last")));
}
#[tokio::test]
async fn refresh_once_and_same_body() {
    for status in [400, 401] {
        let expired = (status, json!({"code":11_244}));
        let (ch, w, server) = prepared(vec![expired.clone(), expired]).await;
        assert!(ch.send_with_receipt(&msg("a", "x"), None).await.is_err());
        server.abort();
        assert_eq!(w.tokens.load(SeqCst), 2);
        let records = w.requests.lock().unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records.first(), records.last());
    }
}
#[tokio::test]
async fn limited_retry_and_exhaustion() {
    let (ch, w, server) = prepared(vec![
        (429, json!({})),
        (429, json!({})),
        (429, json!({"code":40_034_100})),
        (400, json!({"code":40_034_128})),
    ])
    .await;
    for _ in 0..3 {
        assert!(ch.send_with_receipt(&msg("a", "x"), None).await.is_err());
    }
    server.abort();
    let r = w.requests.lock().unwrap();
    assert_eq!(r.len(), 4);
    assert!(r.iter().take(3).all(|v| Some(v) == r.first()));
}
#[tokio::test]
async fn fallback_rebudgets_fenced_tail_and_last_is_plain() {
    let (ch, w, server) = prepared(vec![
        (200, json!({"id":"first"})),
        (403, json!({"code":304_036})),
    ])
    .await;
    let text = format!("```rust\n{}\n```", "界".repeat(500));
    let r = ch.send_with_receipt(&msg("a", &text), None).await.unwrap();
    server.abort();
    assert_eq!(r.status, DeliveryStatus::Delivered);
    assert_eq!(r.message_ids, ["first", "sent", "sent"]);
    assert!(r.delivered_text.ends_with("…\n```"));
    let requests = w.requests.lock().unwrap();
    assert_eq!(requests.len(), 4);
    for (i, (v, kind)) in requests.iter().zip([2, 2, 0, 0]).enumerate() {
        assert_eq!(v.get("msg_seq"), Some(&json!(i + 1)));
        assert_eq!(v.get("msg_type"), Some(&json!(kind)));
        let content = v
            .pointer("/markdown/content")
            .or_else(|| v.get("content"))
            .unwrap()
            .as_str()
            .unwrap();
        assert!(content.chars().count() <= 100);
        assert!(content.starts_with("```rust") && content.ends_with("```"));
    }
    assert_eq!(
        requests.get(1).unwrap().pointer("/markdown/content"),
        requests.get(2).unwrap().get("content")
    );
}
#[tokio::test]
async fn last_credit_skips_markdown_and_strips_links() {
    let (ch, w, server) = prepared(vec![]).await;
    for _ in 0..3 {
        ch.send_with_receipt(&msg("a", "x"), None).await.unwrap();
    }
    let r = ch
        .send_with_receipt(
            &msg("a", "hello https://example.com hi HTTP://example.com"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(r.delivered_text, "hello [link omitted] hi [link omitted]");
    assert!(ch.send_with_receipt(&msg("a", "more"), None).await.is_err());
    server.abort();
    let requests = w.requests.lock().unwrap();
    assert_eq!(requests.len(), 4);
    assert_eq!(requests.last().unwrap().get("msg_type"), Some(&json!(0)));
}
#[tokio::test]
async fn partial_unknown_async_and_permanent_receipts() {
    for (status, body, expected) in [
        (200, json!({}), DeliveryStatus::Uncertain),
        (500, json!({}), DeliveryStatus::Uncertain),
        (403, json!({}), DeliveryStatus::PartialDelivered),
        (
            400,
            json!({"code":11_253}),
            DeliveryStatus::PartialDelivered,
        ),
    ] {
        let (ch, w, server) = prepared(vec![(200, json!({"id":"first"})), (status, body)]).await;
        let r = ch
            .send_with_receipt(&msg("a", &"z".repeat(300)), None)
            .await
            .unwrap();
        server.abort();
        assert_eq!(r.status, expected);
        assert_eq!(r.delivered_text, "z".repeat(100));
        assert_eq!(r.message_ids, ["first"]);
        assert_eq!(w.requests.lock().unwrap().len(), 2);
    }
    let (ch, w, server) = prepared(vec![(202, json!({})), (200, json!({"code":1,"id":"x"}))]).await;
    let r = ch.send_with_receipt(&msg("a", "ok"), None).await.unwrap();
    assert_eq!(r.status, DeliveryStatus::Delivered);
    assert!(r.message_ids.is_empty());
    assert_eq!(r.delivered_text, "ok");
    let r = ch
        .send_with_receipt(&msg("a", "unknown"), None)
        .await
        .unwrap();
    assert_eq!(r.status, DeliveryStatus::Uncertain);
    assert!(r.delivered_text.is_empty());
    let mut proactive = msg("a", "x");
    proactive.reply_to_message_id = None;
    assert!(matches!(
        ch.send_with_receipt(&proactive, None).await,
        Err(SolenError::PolicyDenied {
            component: "channels",
            reason: "official_proactive_send_forbidden"
        })
    ));
    server.abort();
    assert_eq!(w.requests.lock().unwrap().len(), 2);
}
#[test]
fn http_status_semantics_survive_non_json_bodies() {
    assert!(matches!(
        protocol::decode_response(429, 1, b"retry later")
            .unwrap()
            .classify(),
        Outcome::Backoff
    ));
    assert!(matches!(
        protocol::decode_response(403, 1, b"<html>")
            .unwrap()
            .classify(),
        Outcome::Rejected("message_rejected")
    ));
    assert!(matches!(
        protocol::decode_response(500, 1, b"oops"),
        Err(protocol::Failure::Unknown)
    ));
    assert!(matches!(
        protocol::decode_response(429, 1, br#"{"code":40034128}"#)
            .unwrap()
            .classify(),
        Outcome::Exhausted
    ));
    assert!(matches!(
        protocol::decode_response(429, 1, br#"{"code":40034100}"#)
            .unwrap()
            .classify(),
        Outcome::Rejected("proactive_rate_limit")
    ));
}
#[tokio::test]
async fn plain_text_429_retries_same_request_and_sequence() {
    use axum::response::IntoResponse;
    let (mut ch, _) = setup();
    ack(&ch, &event(DM, "a", NOW), 0).await;
    let attempts = Arc::new(AtomicUsize::default());
    let bodies = Arc::new(Mutex::new(Vec::<Value>::new()));
    let count = attempts.clone();
    let seen = bodies.clone();
    let app = Router::new()
        .route(
            "/",
            post(move |Json(body): Json<Value>| async move {
                assert_eq!(body, json!({"appId":"app","clientSecret":"abc"}));
                Json(json!({"access_token":"synthetic","expires_in":"7200"}))
            }),
        )
        .fallback(move |headers: HeaderMap, Json(body): Json<Value>| {
            let count = count.clone();
            let seen = seen.clone();
            async move {
                assert_eq!(headers.get("authorization").unwrap(), "QQBot synthetic");
                seen.lock().unwrap().push(body);
                if count.fetch_add(1, SeqCst) == 0 {
                    (
                        StatusCode::TOO_MANY_REQUESTS,
                        [("retry-after", "1")],
                        "retry later",
                    )
                        .into_response()
                } else {
                    Json(json!({"id":"done"})).into_response()
                }
            }
        });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    ch.auth = Endpoint::local(addr);
    ch.api = Endpoint::local(addr);
    ch.network = ImageFetcher::new().with_allow_loopback_for_test();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let receipt = ch.send_with_receipt(&msg("a", "x"), None).await.unwrap();
    server.abort();
    assert_eq!(receipt.status, DeliveryStatus::Delivered);
    assert_eq!(attempts.load(SeqCst), 2);
    let seen = bodies.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen.first(), seen.get(1));
    assert_eq!(
        seen.first().and_then(|body| body.get("msg_seq")),
        Some(&json!(1))
    );
}
#[tokio::test]
async fn revocation_watermarks_survive_restart_for_group_and_friend() {
    for group in [true, false] {
        let f = Fixture::new();
        let first = channel(&f);
        let (key, kind, payload) = if group {
            (
                GROUP,
                "GROUP_DEL_ROBOT",
                json!({"group_openid":"g","timestamp":NOW}),
            )
        } else {
            (DM, "FRIEND_DEL", json!({"openid":"u","timestamp":NOW}))
        };
        ack(&first, &json!({"op":0,"t":kind,"d":payload}), 0).await;
        drop(first);
        let restarted = channel(&f);
        for (id, ts) in [("equal", NOW), ("earlier", NOW - 1), ("never", NOW - 30)] {
            ack(&restarted, &event(key, id, ts), 0).await;
        }
        assert!(
            f.messages.lock().unwrap().is_empty(),
            "revoked event reopened after restart"
        );
        ack(&restarted, &event(key, "after", NOW + 1), 0).await;
        assert_eq!(f.messages.lock().unwrap().len(), 1);
    }
}
#[tokio::test]
async fn revocation_restore_and_persist_failures_fail_closed() {
    let f = Fixture::new();
    f.revocation_load_fail.store(true, SeqCst);
    let ch = channel(&f);
    ack(&ch, &event(GROUP, "blocked", NOW), 1).await;
    assert!(f.messages.lock().unwrap().is_empty());
    f.revocation_load_fail.store(false, SeqCst);
    f.revocation_persist_fail.store(true, SeqCst);
    ack(
        &ch,
        &json!({"op":0,"t":"GROUP_DEL_ROBOT","d":{"group_openid":"g","timestamp":NOW}}),
        1,
    )
    .await;
    ack(&ch, &event(GROUP, "blocked", NOW), 0).await;
    assert!(f.messages.lock().unwrap().is_empty());
}

#[tokio::test]
async fn revocation_blocks_active_slot_send_while_persistence_is_pending() {
    let f = Fixture::new();
    let mut ch = channel(&f);
    ch.config.enable_markdown = true;
    ack(&ch, &event(DM, "a", NOW), 0).await;
    let wire = Arc::new(Wire::default());
    let server = mock(&mut ch, wire.clone()).await;
    let ch = Arc::new(ch);
    f.revocation_block.store(true, SeqCst);
    let revoke = tokio::spawn({
        let ch = ch.clone();
        async move {
            let body = json!({"op":0,"t":"FRIEND_DEL","d":{"openid":"u","timestamp":NOW + 1}});
            call(&ch, &body).await
        }
    });
    tokio::time::timeout(Duration::from_secs(5), f.revocation_entered.notified())
        .await
        .expect("persist entered");
    assert!(ch.send_with_receipt(&msg("a", "late"), None).await.is_err());
    assert!(wire.requests.lock().unwrap().is_empty());
    f.revocation_release.notify_one();
    let response = tokio::time::timeout(Duration::from_secs(5), revoke)
        .await
        .expect("join")
        .expect("task");
    assert_eq!(response.status, Status::Ok);
    assert_eq!(
        serde_json::from_str::<Value>(&response.body).unwrap(),
        json!({"op":12,"d":0})
    );
    assert!(
        ch.send_with_receipt(&msg("a", "after"), None)
            .await
            .is_err()
    );
    assert!(wire.requests.lock().unwrap().is_empty());
    server.abort();
}

mod r4_revoke {
    use super::*;
    use tokio::sync::Notify;
    use tokio::time::timeout;

    const LIMIT: Duration = Duration::from_secs(3);
    #[derive(Default)]
    struct BlockingDns {
        entered: Notify,
        release: Notify,
    }
    impl crate::ImageDnsResolver for BlockingDns {
        fn resolve<'a>(
            &'a self,
            host: &'a str,
            port: u16,
        ) -> BoxFuture<'a, Result<Vec<std::net::SocketAddr>, crate::ImageFetchError>> {
            Box::pin(async move {
                assert_eq!(host, "example.com");
                self.entered.notify_one();
                self.release.notified().await;
                Ok(vec![std::net::SocketAddr::from((
                    std::net::Ipv4Addr::LOCALHOST,
                    port,
                ))])
            })
        }
    }
    #[derive(Clone, Copy)]
    enum Persist {
        Ok,
        Fail,
    }
    #[derive(Clone, Copy)]
    enum Stage {
        Pending,
        Acknowledged,
    }
    // Shared helper: blocks the outbound business request inside DNS, performs a revocation while
    // the slot is frozen, and requires zero business requests on the loopback server.
    async fn run(key: &str, persist: Persist, stage: Stage) {
        let (mut ch, f) = setup();
        f.revocation_block.store(true, SeqCst);
        f.revocation_persist_fail
            .store(matches!(persist, Persist::Fail), SeqCst);
        ack(&ch, &event(key, "a", NOW), 0).await;
        let dns = Arc::new(BlockingDns::default());
        let wire = Arc::new(AtomicUsize::new(0));
        let hits = wire.clone();
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        ch.api = Endpoint::test_http_host("example.com", addr.port());
        ch.network = crate::ImageFetcher::new()
            .with_allow_loopback_for_test()
            .with_dns_resolver(dns.clone());
        ch.tokens
            .get(|_, _| async { Ok((SecretValue::new("synthetic"), 120)) })
            .await
            .unwrap();
        let app = Router::new().fallback(move |Json(v): Json<Value>| async move {
            assert_eq!(v.get("msg_id"), Some(&json!("a")));
            hits.fetch_add(1, SeqCst);
            Json(json!({"id": "ok"}))
        });
        let srv = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let mut m = msg("a", "fixture");
        m.conversation_key = ConversationKey::parse(key).unwrap();
        let kind = if key == DM {
            "FRIEND_DEL"
        } else {
            "GROUP_DEL_ROBOT"
        };
        let revoke =
            json!({"op":0,"t":kind,"d":{"timestamp":NOW+1,"openid":"u","group_openid":"g"}});
        let mut tx = Box::pin(ch.send_with_receipt(&m, None));
        assert!(futures_util::poll!(&mut tx).is_pending());
        timeout(LIMIT, dns.entered.notified()).await.unwrap();
        assert_eq!(wire.load(SeqCst), 0);
        let mut rev = Box::pin(call(&ch, &revoke));
        assert!(futures_util::poll!(&mut rev).is_pending());
        timeout(LIMIT, f.revocation_entered.notified())
            .await
            .unwrap();
        let slot = ch.tracker.slot(&ch.key(key, "a")).unwrap();
        assert!(slot.check(NOW, None).is_err());
        match stage {
            Stage::Acknowledged => {
                f.revocation_release.notify_one();
                let response = timeout(LIMIT, rev).await.unwrap();
                assert_eq!(response.status, Status::Ok);
                assert_eq!(
                    serde_json::from_str::<Value>(&response.body).unwrap(),
                    json!({"op":12,"d":u8::from(matches!(persist, Persist::Fail))})
                );
                dns.release.notify_one();
                assert!(timeout(LIMIT, tx).await.unwrap().is_err());
            }
            Stage::Pending => {
                dns.release.notify_one();
                assert!(timeout(LIMIT, tx).await.unwrap().is_err());
                f.revocation_release.notify_one();
                let response = timeout(LIMIT, rev).await.unwrap();
                assert_eq!(response.status, Status::Ok);
                assert_eq!(
                    serde_json::from_str::<Value>(&response.body).unwrap(),
                    json!({"op":12,"d":u8::from(matches!(persist, Persist::Fail))})
                );
            }
        }
        assert!(
            timeout(LIMIT, ch.send_with_receipt(&m, None))
                .await
                .unwrap()
                .is_err()
        );
        assert_eq!(wire.load(SeqCst), 0);
        srv.abort();
    }
    #[tokio::test]
    async fn dns_resolution_does_not_bypass_pending_revocation() {
        run(DM, Persist::Ok, Stage::Pending).await;
        run(GROUP, Persist::Ok, Stage::Pending).await;
    }
    #[tokio::test]
    async fn dns_resolution_does_not_bypass_acknowledged_or_failed_revocation() {
        run(GROUP, Persist::Ok, Stage::Acknowledged).await;
        run(DM, Persist::Fail, Stage::Acknowledged).await;
    }
}

mod r5_slot_revocation {
    use super::*;
    use std::{
        net::{Ipv4Addr, SocketAddr},
        time::Duration,
    };
    use tokio::{io::AsyncReadExt, time::timeout};

    struct LoopbackDns;
    impl crate::ImageDnsResolver for LoopbackDns {
        fn resolve<'a>(
            &'a self,
            _: &'a str,
            port: u16,
        ) -> BoxFuture<'a, Result<Vec<SocketAddr>, crate::ImageFetchError>> {
            Box::pin(async move { Ok(vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))]) })
        }
    }
    #[tokio::test]
    async fn revocation_aborts_pending_tcp_exchange_before_first_write() {
        let (mut ch, _) = setup();
        ack(&ch, &event(DM, "a", NOW), 0).await;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        ch.api = Endpoint::test_http_host("example.com", listener.local_addr().unwrap().port());
        ch.network = ImageFetcher::new()
            .with_allow_loopback_for_test()
            .with_dns_resolver(Arc::new(LoopbackDns));
        ch.tokens
            .get(|_, _| async { Ok((SecretValue::new("fixture"), 120)) })
            .await
            .unwrap();
        let mut message = msg("a", "fixture");
        message.conversation_key = ConversationKey::parse(DM).unwrap();
        let mut tx = ch.send_with_receipt(&message, None);
        assert!(futures_util::poll!(&mut tx).is_pending());
        let (mut io, _) = timeout(Duration::from_secs(3), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut buf = [0_u8; 4096];
        assert!(
            timeout(Duration::from_millis(20), io.peek(&mut buf))
                .await
                .is_err()
        );
        let revoke = json!({"op":0,"t":"FRIEND_DEL","d":{"timestamp":NOW+1,"openid":"u","group_openid":"g"}});
        ack(&ch, &revoke, 0).await;
        assert!(
            ch.tracker
                .slot(&ch.key(DM, "a"))
                .unwrap()
                .check(NOW, None)
                .is_err()
        );
        assert!(
            timeout(Duration::from_millis(20), io.peek(&mut buf))
                .await
                .is_err()
        );
        let receipt = timeout(Duration::from_secs(3), tx).await.unwrap().unwrap();
        assert_eq!(receipt.status, DeliveryStatus::Uncertain);
        assert_eq!(
            timeout(Duration::from_secs(3), io.read(&mut buf))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }
}

mod first_write_boundary {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        time::timeout,
    };

    const LIMIT: Duration = Duration::from_secs(3);
    struct LoopbackDns;
    impl crate::ImageDnsResolver for LoopbackDns {
        fn resolve<'a>(
            &'a self,
            _: &'a str,
            port: u16,
        ) -> BoxFuture<'a, Result<Vec<std::net::SocketAddr>, crate::ImageFetchError>> {
            Box::pin(async move {
                Ok(vec![std::net::SocketAddr::from((
                    std::net::Ipv4Addr::LOCALHOST,
                    port,
                ))])
            })
        }
    }
    #[derive(Clone, Copy)]
    enum Stage {
        RevokedBeforeDispatch,
        RevokedAfterDispatch,
        DeadlineEdge,
        BeforeDeadline,
    }
    // Drives the loopback exchange to the exact boundary under test while the runtime never
    // yields after the revoke/clock change, then reports the bytes the peer observed.
    async fn exchange(key: &str, stage: Stage) -> (usize, Option<DeliveryStatus>) {
        let (mut ch, f) = setup();
        ack(&ch, &event(key, "a", NOW), 0).await;
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        ch.api = Endpoint::test_http_host("example.com", listener.local_addr().unwrap().port());
        ch.network = ImageFetcher::new()
            .with_allow_loopback_for_test()
            .with_dns_resolver(Arc::new(LoopbackDns));
        ch.tokens
            .get(|_, _| async { Ok((SecretValue::new("fixture"), 7200)) })
            .await
            .unwrap();
        let mut message = msg("a", "fixture");
        message.conversation_key = ConversationKey::parse(key).unwrap();
        let kind = if key == DM {
            "FRIEND_DEL"
        } else {
            "GROUP_DEL_ROBOT"
        };
        let revoke =
            json!({"op":0,"t":kind,"d":{"timestamp":NOW+1,"openid":"u","group_openid":"g"}});
        let mut tx = ch.send_with_receipt(&message, None);
        assert!(futures_util::poll!(&mut tx).is_pending());
        let (io, _) = timeout(LIMIT, listener.accept()).await.unwrap().unwrap();
        let mut buf = [0_u8; 4096];
        assert!(
            timeout(Duration::from_millis(20), io.peek(&mut buf))
                .await
                .is_err()
        );
        if matches!(stage, Stage::RevokedAfterDispatch) {
            assert!(futures_util::poll!(&mut tx).is_pending());
            assert!(matches!(
                io.try_read(&mut buf),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
            ));
        }
        let active = match stage {
            Stage::RevokedBeforeDispatch | Stage::RevokedAfterDispatch => {
                ack(&ch, &revoke, 0).await;
                false
            }
            Stage::DeadlineEdge => {
                f.now.store(NOW + 3600, SeqCst);
                false
            }
            Stage::BeforeDeadline => {
                f.now.store(NOW + 3599, SeqCst);
                true
            }
        };
        assert_eq!(
            ch.tracker
                .slot(&ch.key(key, "a"))
                .unwrap()
                .check(ch.now(), None)
                .is_ok(),
            active
        );
        let stdio = io.into_std().unwrap();
        stdio.set_nonblocking(false).unwrap();
        stdio
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        assert!(matches!(
            stdio.peek(&mut buf),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                )
        ));
        stdio.set_nonblocking(true).unwrap();
        let mut io = tokio::net::TcpStream::from_std(stdio).unwrap();
        if matches!(stage, Stage::RevokedAfterDispatch) {
            tokio::task::yield_now().await;
        }
        let wire = async {
            let n = io.read(&mut buf).await.unwrap();
            if n == 0 {
                return 0;
            }
            assert!(buf.get(..n).unwrap().starts_with(b"POST "));
            io.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"id\":\"ok\"}",
            )
            .await
            .unwrap();
            1
        };
        let (reply, posts) = timeout(LIMIT, async { tokio::join!(tx, wire) })
            .await
            .unwrap();
        (posts, reply.ok().map(|receipt| receipt.status))
    }
    #[tokio::test]
    async fn revocation_before_first_write_blocks_queued_requests() {
        for key in [DM, GROUP] {
            for stage in [Stage::RevokedBeforeDispatch, Stage::RevokedAfterDispatch] {
                let (posts, status) = exchange(key, stage).await;
                assert_eq!(posts, 0);
                assert_eq!(status, Some(DeliveryStatus::Uncertain));
            }
        }
    }
    #[tokio::test]
    async fn deadline_expiry_before_first_write_blocks_queued_requests() {
        for key in [DM, GROUP] {
            let (posts, status) = exchange(key, Stage::DeadlineEdge).await;
            assert_eq!(posts, 0);
            assert_eq!(status, Some(DeliveryStatus::Uncertain));
        }
    }
    #[tokio::test]
    async fn request_before_deadline_still_delivers() {
        let (posts, status) = exchange(DM, Stage::BeforeDeadline).await;
        assert_eq!(posts, 1);
        assert_eq!(status, Some(DeliveryStatus::Delivered));
    }
    #[tokio::test]
    async fn revocation_after_dispatch_keeps_uncertain_without_retrying_batch() {
        let (mut ch, _) = setup();
        ack(&ch, &event(DM, "a", NOW), 0).await;
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        ch.api = Endpoint::test_http_host("example.com", listener.local_addr().unwrap().port());
        ch.network = ImageFetcher::new()
            .with_allow_loopback_for_test()
            .with_dns_resolver(Arc::new(LoopbackDns));
        ch.tokens
            .get(|_, _| async { Ok((SecretValue::new("fixture"), 7200)) })
            .await
            .unwrap();
        let received = Arc::new(tokio::sync::Notify::new());
        let mut message = msg("a", "fixture");
        message.conversation_key = ConversationKey::parse(DM).unwrap();
        let mut tx = ch.send_with_receipt(&message, None);
        assert!(futures_util::poll!(&mut tx).is_pending());
        let (mut io, _) = timeout(LIMIT, listener.accept()).await.unwrap().unwrap();
        let server = {
            let received = received.clone();
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let n = io.read(&mut buf).await.unwrap();
                assert!(buf.get(..n).unwrap().starts_with(b"POST "));
                received.notify_one();
                std::future::pending::<()>().await;
            })
        };
        assert!(futures_util::poll!(&mut tx).is_pending());
        timeout(LIMIT, received.notified()).await.unwrap();
        ack(
            &ch,
            &json!({"op":0,"t":"FRIEND_DEL","d":{"timestamp":NOW+1,"openid":"u","group_openid":"g"}}),
            0,
        )
        .await;
        let receipt = timeout(LIMIT, tx).await.unwrap().unwrap();
        assert_eq!(receipt.status, DeliveryStatus::Uncertain);
        assert!(receipt.delivered_text.is_empty());
        assert!(receipt.message_ids.is_empty());
        server.abort();
    }
}

mod r7_queued_deadline {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        time::timeout,
    };

    const LIMIT: Duration = Duration::from_secs(3);
    struct LoopbackDns;
    impl crate::ImageDnsResolver for LoopbackDns {
        fn resolve<'a>(
            &'a self,
            _: &'a str,
            port: u16,
        ) -> BoxFuture<'a, Result<Vec<std::net::SocketAddr>, crate::ImageFetchError>> {
            Box::pin(async move {
                Ok(vec![std::net::SocketAddr::from((
                    std::net::Ipv4Addr::LOCALHOST,
                    port,
                ))])
            })
        }
    }
    async fn prepared(key: &str) -> (QqOfficialChannel, Arc<Fixture>, TcpListener) {
        let (mut ch, f) = setup();
        ack(&ch, &event(key, "a", NOW), 0).await;
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        ch.api = Endpoint::test_http_host("example.com", listener.local_addr().unwrap().port());
        ch.network = ImageFetcher::new()
            .with_allow_loopback_for_test()
            .with_dns_resolver(Arc::new(LoopbackDns));
        ch.tokens
            .get(|_, _| async { Ok((SecretValue::new("fixture"), 7200)) })
            .await
            .unwrap();
        (ch, f, listener)
    }
    fn outbound(key: &str) -> OutboundMessage {
        let mut message = msg("a", "fixture");
        message.conversation_key = ConversationKey::parse(key).unwrap();
        message
    }
    // Reproduces the 3599s -> 3600s race after the request is queued in the connection task:
    // the gate-denial observation must retire the parked send before that task can write.
    #[tokio::test]
    async fn queued_deadline_gate_denial_blocks_first_write_after_connection_turn() {
        for key in [DM, GROUP] {
            let (ch, f, listener) = prepared(key).await;
            f.now.store(NOW + 3599, SeqCst);
            let message = outbound(key);
            let mut tx = ch.send_with_receipt(&message, None);
            assert!(futures_util::poll!(&mut tx).is_pending());
            let (io, _) = timeout(LIMIT, listener.accept()).await.unwrap().unwrap();
            let mut buf = [0_u8; 4096];
            assert!(
                timeout(Duration::from_millis(20), io.peek(&mut buf))
                    .await
                    .is_err()
            );
            assert!(futures_util::poll!(&mut tx).is_pending());
            assert!(matches!(
                io.try_read(&mut buf),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
            ));
            f.now.store(NOW + 3600, SeqCst);
            assert!(
                ch.tracker
                    .slot(&ch.key(key, "a"))
                    .unwrap()
                    .check(ch.now(), None)
                    .is_err()
            );
            let stdio = io.into_std().unwrap();
            stdio.set_nonblocking(false).unwrap();
            stdio
                .set_read_timeout(Some(Duration::from_millis(20)))
                .unwrap();
            assert!(matches!(
                stdio.peek(&mut buf),
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    )
            ));
            stdio.set_nonblocking(true).unwrap();
            let mut io = tokio::net::TcpStream::from_std(stdio).unwrap();
            tokio::task::yield_now().await;
            let wire = async {
                let n = io.read(&mut buf).await.unwrap();
                if n == 0 {
                    return 0;
                }
                assert!(buf.get(..n).unwrap().starts_with(b"POST "));
                io.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"id\":\"ok\"}",
                )
                .await
                .unwrap();
                1
            };
            let (reply, posts) = timeout(LIMIT, async { tokio::join!(tx, wire) })
                .await
                .unwrap();
            let receipt = reply.unwrap();
            assert_eq!(posts, 0);
            assert_eq!(receipt.status, DeliveryStatus::Uncertain);
            assert!(receipt.delivered_text.is_empty());
            assert!(receipt.message_ids.is_empty());
        }
    }
    // Once POST bytes may have left, expiry must still converge to Uncertain and never retry.
    #[tokio::test]
    async fn expiry_after_dispatch_keeps_uncertain_without_retrying_batch() {
        for key in [DM, GROUP] {
            let (ch, f, listener) = prepared(key).await;
            let message = outbound(key);
            let mut tx = ch.send_with_receipt(&message, None);
            assert!(futures_util::poll!(&mut tx).is_pending());
            let (mut io, _) = timeout(LIMIT, listener.accept()).await.unwrap().unwrap();
            let posts = Arc::new(AtomicUsize::new(0));
            let received = Arc::new(tokio::sync::Notify::new());
            let server = {
                let posts = Arc::clone(&posts);
                let received = Arc::clone(&received);
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let n = io.read(&mut buf).await.unwrap();
                    assert!(buf.get(..n).unwrap().starts_with(b"POST "));
                    posts.fetch_add(1, SeqCst);
                    received.notify_one();
                    std::future::pending::<()>().await;
                })
            };
            assert!(futures_util::poll!(&mut tx).is_pending());
            timeout(LIMIT, received.notified()).await.unwrap();
            f.now.store(NOW + 3600, SeqCst);
            assert!(
                ch.tracker
                    .slot(&ch.key(key, "a"))
                    .unwrap()
                    .check(ch.now(), None)
                    .is_err()
            );
            let receipt = timeout(LIMIT, tx).await.unwrap().unwrap();
            assert_eq!(receipt.status, DeliveryStatus::Uncertain);
            assert!(receipt.delivered_text.is_empty());
            assert!(receipt.message_ids.is_empty());
            tokio::task::yield_now().await;
            assert_eq!(posts.load(SeqCst), 1);
            server.abort();
        }
    }
}

mod first_write_gate {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        time::timeout,
    };

    const LIMIT: Duration = Duration::from_secs(3);

    struct LoopbackDns;
    impl crate::ImageDnsResolver for LoopbackDns {
        fn resolve<'a>(
            &'a self,
            _: &'a str,
            port: u16,
        ) -> BoxFuture<'a, Result<Vec<std::net::SocketAddr>, crate::ImageFetchError>> {
            Box::pin(async move {
                Ok(vec![std::net::SocketAddr::from((
                    std::net::Ipv4Addr::LOCALHOST,
                    port,
                ))])
            })
        }
    }

    #[derive(Clone, Copy)]
    enum OutcomeMode {
        Valid,
        Expire,
        Revoke,
    }

    async fn prepared(key: &str) -> (QqOfficialChannel, Arc<Fixture>, TcpListener) {
        let (mut ch, f) = setup();
        ack(&ch, &event(key, "a", NOW), 0).await;
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        ch.api = Endpoint::test_http_host("example.com", listener.local_addr().unwrap().port());
        ch.network = ImageFetcher::new()
            .with_allow_loopback_for_test()
            .with_dns_resolver(Arc::new(LoopbackDns));
        ch.tokens
            .get(|_, _| async { Ok((SecretValue::new("fixture"), 7200)) })
            .await
            .unwrap();
        (ch, f, listener)
    }

    fn outbound(key: &str) -> OutboundMessage {
        let mut message = msg("a", "fixture");
        message.conversation_key = ConversationKey::parse(key).unwrap();
        message
    }

    // Keeps a valid slot at 3599s, arms the queued request inside the hyper connection task, then
    // changes slot state without ever calling `slot.check`. The peer observes whether the first
    // write still reaches the loopback socket.
    async fn exchange(key: &str, mode: OutcomeMode) -> (usize, Option<DeliveryStatus>) {
        let (ch, f, listener) = prepared(key).await;
        f.now.store(NOW + 3599, SeqCst);
        let message = outbound(key);
        let mut tx = ch.send_with_receipt(&message, None);
        assert!(futures_util::poll!(&mut tx).is_pending());
        let (io, _) = timeout(LIMIT, listener.accept()).await.unwrap().unwrap();
        let mut buf = [0_u8; 4096];
        assert!(
            timeout(Duration::from_millis(20), io.peek(&mut buf))
                .await
                .is_err()
        );
        assert!(futures_util::poll!(&mut tx).is_pending());
        assert!(matches!(
            io.try_read(&mut buf),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
        ));
        match mode {
            OutcomeMode::Valid => {}
            OutcomeMode::Expire => f.now.store(NOW + 3600, SeqCst),
            OutcomeMode::Revoke => {
                let kind = if key == DM {
                    "FRIEND_DEL"
                } else {
                    "GROUP_DEL_ROBOT"
                };
                ack(
                    &ch,
                    &json!({"op":0,"t":kind,"d":{"timestamp":NOW+1,"openid":"u","group_openid":"g"}}),
                    0,
                )
                .await;
            }
        }
        let stdio = io.into_std().unwrap();
        stdio.set_nonblocking(false).unwrap();
        stdio
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        assert!(matches!(
            stdio.peek(&mut buf),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                )
        ));
        stdio.set_nonblocking(true).unwrap();
        let mut io = tokio::net::TcpStream::from_std(stdio).unwrap();
        tokio::task::yield_now().await;
        let wire = async {
            let n = io.read(&mut buf).await.unwrap();
            if n == 0 {
                return 0;
            }
            assert!(buf.get(..n).unwrap().starts_with(b"POST "));
            io.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"id\":\"ok\"}",
            )
            .await
            .unwrap();
            1
        };
        let (reply, posts) = timeout(LIMIT, async { tokio::join!(tx, wire) })
            .await
            .unwrap();
        (posts, reply.ok().map(|receipt| receipt.status))
    }

    #[tokio::test]
    async fn queued_send_denied_at_first_write_without_slot_check() {
        for key in [DM, GROUP] {
            for mode in [OutcomeMode::Expire, OutcomeMode::Revoke] {
                let (posts, status) = exchange(key, mode).await;
                assert_eq!(posts, 0);
                assert_eq!(status, Some(DeliveryStatus::Uncertain));
            }
        }
    }

    #[tokio::test]
    async fn queued_send_before_deadline_delivers_at_first_write() {
        for key in [DM, GROUP] {
            let (posts, status) = exchange(key, OutcomeMode::Valid).await;
            assert_eq!(posts, 1);
            assert_eq!(status, Some(DeliveryStatus::Delivered));
        }
    }
}

mod caller_cancel_gate {
    use super::*;
    use solen_core::ports::CancelTokenPort;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        time::timeout,
    };

    const LIMIT: Duration = Duration::from_secs(3);
    struct LoopbackDns;
    impl crate::ImageDnsResolver for LoopbackDns {
        fn resolve<'a>(
            &'a self,
            _: &'a str,
            port: u16,
        ) -> BoxFuture<'a, Result<Vec<std::net::SocketAddr>, crate::ImageFetchError>> {
            Box::pin(async move {
                Ok(vec![std::net::SocketAddr::from((
                    std::net::Ipv4Addr::LOCALHOST,
                    port,
                ))])
            })
        }
    }
    struct Stop(tokio_util::sync::CancellationToken);
    impl CancelTokenPort for Stop {
        fn is_cancelled(&self) -> bool {
            self.0.is_cancelled()
        }
        fn cancelled(&self) -> BoxFuture<'_, ()> {
            Box::pin(self.0.cancelled())
        }
        fn cancel_probe(&self) -> Arc<dyn Fn() -> bool + Send + Sync> {
            let token = self.0.clone();
            Arc::new(move || token.is_cancelled())
        }
    }
    // Adapter that records every waker handed to its pending cancel future so tests can issue
    // bare wakes that must be treated as re-poll hints rather than cancellation.
    struct RecordedStop {
        token: tokio_util::sync::CancellationToken,
        waiters: Mutex<Vec<std::task::Waker>>,
    }
    impl RecordedStop {
        fn new() -> Self {
            Self {
                token: tokio_util::sync::CancellationToken::new(),
                waiters: Mutex::new(Vec::new()),
            }
        }
    }
    impl CancelTokenPort for RecordedStop {
        fn is_cancelled(&self) -> bool {
            self.token.is_cancelled()
        }
        fn cancelled(&self) -> BoxFuture<'_, ()> {
            let mut wait = Box::pin(self.token.cancelled());
            let waiters = &self.waiters;
            Box::pin(std::future::poll_fn(move |cx| {
                let state = std::future::Future::poll(wait.as_mut(), cx);
                if state.is_pending() {
                    waiters.lock().unwrap().push(cx.waker().clone());
                }
                state
            }))
        }
        fn cancel_probe(&self) -> Arc<dyn Fn() -> bool + Send + Sync> {
            let token = self.token.clone();
            Arc::new(move || token.is_cancelled())
        }
    }
    async fn prepared(key: &str) -> (QqOfficialChannel, Arc<Fixture>, TcpListener) {
        let (mut ch, f) = setup();
        ack(&ch, &event(key, "a", NOW), 0).await;
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        ch.api = Endpoint::test_http_host("example.com", listener.local_addr().unwrap().port());
        ch.network = ImageFetcher::new()
            .with_allow_loopback_for_test()
            .with_dns_resolver(Arc::new(LoopbackDns));
        ch.tokens
            .get(|_, _| async { Ok((SecretValue::new("fixture"), 7200)) })
            .await
            .unwrap();
        (ch, f, listener)
    }
    fn outbound(key: &str) -> OutboundMessage {
        let mut message = msg("a", "fixture");
        message.conversation_key = ConversationKey::parse(key).unwrap();
        message
    }
    async fn read_post(io: &mut tokio::net::TcpStream, buf: &mut [u8]) -> Option<Value> {
        let mut end = 0_usize;
        loop {
            let filled = buf.get(..end).unwrap_or_default();
            if let Some(pos) = filled.windows(4).position(|w| w == b"\r\n\r\n") {
                let headers = std::str::from_utf8(filled.get(..pos).unwrap_or_default())
                    .unwrap()
                    .to_ascii_lowercase();
                let size = headers
                    .lines()
                    .find_map(|s| s.strip_prefix("content-length: "))
                    .unwrap()
                    .parse::<usize>()
                    .unwrap();
                let body_start = pos.saturating_add(4);
                let body_end = body_start.saturating_add(size);
                if end >= body_end {
                    assert!(filled.starts_with(b"POST "));
                    let body: Value = serde_json::from_slice(
                        filled.get(body_start..body_end).unwrap_or_default(),
                    )
                    .unwrap();
                    io.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"id\":\"ok\"}",
                    )
                    .await
                    .unwrap();
                    return Some(body);
                }
            }
            let target = buf.get_mut(end..).unwrap_or_default();
            let delta = io.read(target).await.unwrap();
            if delta == 0 {
                assert_eq!(end, 0, "connection closed mid-request");
                return None;
            }
            end = end.saturating_add(delta);
            let filled = buf.get(..end).unwrap_or_default();
            let prefix = b"POST ";
            if filled.len() <= prefix.len() {
                assert!(prefix.starts_with(filled));
            } else {
                assert!(filled.starts_with(prefix));
            }
        }
    }
    async fn settle_peer(io: tokio::net::TcpStream, buf: &mut [u8]) -> tokio::net::TcpStream {
        let stdio = io.into_std().unwrap();
        stdio.set_nonblocking(false).unwrap();
        stdio
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        assert!(matches!(
            stdio.peek(buf),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                )
        ));
        stdio.set_nonblocking(true).unwrap();
        let io = tokio::net::TcpStream::from_std(stdio).unwrap();
        tokio::task::yield_now().await;
        io
    }
    // Cancellation racing the queued request must stop the first write at the frame gate and
    // must not revoke or exhaust the trigger slot for subsequent calls.
    #[tokio::test]
    async fn caller_cancel_blocks_queued_send_and_keeps_slot_usable() {
        for key in [DM, GROUP] {
            let (ch, f, listener) = prepared(key).await;
            f.now.store(NOW + 3599, SeqCst);
            let message = outbound(key);
            let stop = Stop(tokio_util::sync::CancellationToken::new());
            let mut tx = ch.send_with_receipt(&message, Some(&stop));
            assert!(futures_util::poll!(&mut tx).is_pending());
            let (io, _) = timeout(LIMIT, listener.accept()).await.unwrap().unwrap();
            let mut buf = [0_u8; 4096];
            assert!(
                timeout(Duration::from_millis(20), io.peek(&mut buf))
                    .await
                    .is_err()
            );
            assert!(futures_util::poll!(&mut tx).is_pending());
            assert!(matches!(
                io.try_read(&mut buf),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
            ));
            stop.0.cancel();
            let slot = ch.tracker.slot(&ch.key(key, "a")).unwrap();
            assert!(slot.check(ch.now(), None).is_ok());
            let mut io = settle_peer(io, &mut buf).await;
            let wire = async { usize::from(read_post(&mut io, &mut buf).await.is_some()) };
            let (reply, posts) = timeout(LIMIT, async { tokio::join!(tx, wire) })
                .await
                .unwrap();
            let receipt = reply.unwrap();
            assert_eq!(posts, 0);
            assert_eq!(receipt.status, DeliveryStatus::Uncertain);
            assert!(receipt.delivered_text.is_empty());
            assert!(receipt.message_ids.is_empty());
            assert!(slot.check(ch.now(), None).is_ok());
            assert!(!slot.revoked_token().is_cancelled());
            // The cancelled attempt consumed only its own sequence; the slot still authorizes.
            let mut tx = ch.send_with_receipt(&message, None);
            assert!(futures_util::poll!(&mut tx).is_pending());
            let (mut io, _) = timeout(LIMIT, listener.accept()).await.unwrap().unwrap();
            let wire = async {
                let body = timeout(LIMIT, read_post(&mut io, &mut buf))
                    .await
                    .unwrap()
                    .expect("follow-up POST");
                assert_eq!(body.get("msg_seq").and_then(Value::as_u64), Some(2));
                assert_eq!(body.get("content").and_then(Value::as_str), Some("fixture"));
            };
            let (reply, ()) = timeout(LIMIT, async { tokio::join!(tx, wire) })
                .await
                .unwrap();
            let receipt = reply.unwrap();
            assert_eq!(receipt.status, DeliveryStatus::Delivered);
            assert_eq!(receipt.primary_message_id.as_deref(), Some("ok"));
            assert_eq!(receipt.delivered_text, "fixture");
        }
    }
    #[tokio::test]
    async fn uncancelled_queued_send_delivers_with_first_sequence() {
        for key in [DM, GROUP] {
            let (ch, f, listener) = prepared(key).await;
            f.now.store(NOW + 3599, SeqCst);
            let message = outbound(key);
            let stop = Stop(tokio_util::sync::CancellationToken::new());
            let mut tx = ch.send_with_receipt(&message, Some(&stop));
            assert!(futures_util::poll!(&mut tx).is_pending());
            let (io, _) = timeout(LIMIT, listener.accept()).await.unwrap().unwrap();
            let mut buf = [0_u8; 4096];
            assert!(
                timeout(Duration::from_millis(20), io.peek(&mut buf))
                    .await
                    .is_err()
            );
            assert!(futures_util::poll!(&mut tx).is_pending());
            assert!(matches!(
                io.try_read(&mut buf),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
            ));
            let mut io = settle_peer(io, &mut buf).await;
            let wire = async {
                let body = read_post(&mut io, &mut buf).await.expect("POST");
                assert_eq!(body.get("msg_seq").and_then(Value::as_u64), Some(1));
                assert_eq!(body.get("content").and_then(Value::as_str), Some("fixture"));
            };
            let (reply, ()) = timeout(LIMIT, async { tokio::join!(tx, wire) })
                .await
                .unwrap();
            let receipt = reply.unwrap();
            assert_eq!(receipt.status, DeliveryStatus::Delivered);
            assert_eq!(receipt.primary_message_id.as_deref(), Some("ok"));
        }
    }
    // A bare wake from the port only requests re-polling; an uncancelled queued send must still
    // deliver on the wire while leaving the shared slot authorized for reuse.
    #[tokio::test]
    async fn spurious_wake_and_wake_by_ref_deliver_without_cancelling() {
        for key in [DM, GROUP] {
            for by_ref in [false, true] {
                let (ch, f, listener) = prepared(key).await;
                f.now.store(NOW + 3599, SeqCst);
                let message = outbound(key);
                let stop = RecordedStop::new();
                let mut tx = ch.send_with_receipt(&message, Some(&stop));
                assert!(futures_util::poll!(&mut tx).is_pending());
                let (io, _) = timeout(LIMIT, listener.accept()).await.unwrap().unwrap();
                let mut buf = [0_u8; 4096];
                assert!(
                    timeout(Duration::from_millis(20), io.peek(&mut buf))
                        .await
                        .is_err()
                );
                assert!(futures_util::poll!(&mut tx).is_pending());
                assert!(matches!(
                    io.try_read(&mut buf),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
                ));
                let waiters: Vec<std::task::Waker> =
                    std::mem::take(&mut *stop.waiters.lock().unwrap());
                assert!(waiters.len() >= 2);
                for waker in waiters {
                    if by_ref {
                        waker.wake_by_ref();
                    } else {
                        waker.wake();
                    }
                }
                assert!(!stop.is_cancelled());
                let slot = ch.tracker.slot(&ch.key(key, "a")).unwrap();
                assert!(slot.check(ch.now(), None).is_ok());
                let mut io = settle_peer(io, &mut buf).await;
                let wire = async {
                    let body = read_post(&mut io, &mut buf).await.expect("POST");
                    assert_eq!(body.get("msg_seq").and_then(Value::as_u64), Some(1));
                    assert_eq!(body.get("content").and_then(Value::as_str), Some("fixture"));
                };
                let (reply, ()) = timeout(LIMIT, async { tokio::join!(tx, wire) })
                    .await
                    .unwrap();
                let receipt = reply.unwrap();
                assert_eq!(receipt.status, DeliveryStatus::Delivered);
                assert_eq!(receipt.primary_message_id.as_deref(), Some("ok"));
                assert_eq!(receipt.delivered_text, "fixture");
                assert!(slot.check(ch.now(), None).is_ok());
                assert!(!slot.revoked_token().is_cancelled());
            }
        }
    }
    // Cancellation after extra pending polls, with the connection task scheduled before the
    // sender re-verifies, still releases no first frame and leaves the shared slot usable.
    #[tokio::test]
    async fn cancel_after_extra_pending_polls_blocks_first_write_and_keeps_slot_usable() {
        for key in [DM, GROUP] {
            let (ch, f, listener) = prepared(key).await;
            f.now.store(NOW + 3599, SeqCst);
            let message = outbound(key);
            let stop = Stop(tokio_util::sync::CancellationToken::new());
            let mut tx = ch.send_with_receipt(&message, Some(&stop));
            assert!(futures_util::poll!(&mut tx).is_pending());
            let (io, _) = timeout(LIMIT, listener.accept()).await.unwrap().unwrap();
            let mut buf = [0_u8; 4096];
            assert!(
                timeout(Duration::from_millis(20), io.peek(&mut buf))
                    .await
                    .is_err()
            );
            for _ in 0..3 {
                assert!(futures_util::poll!(&mut tx).is_pending());
            }
            assert!(matches!(
                io.try_read(&mut buf),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
            ));
            stop.0.cancel();
            assert!(stop.is_cancelled());
            let slot = ch.tracker.slot(&ch.key(key, "a")).unwrap();
            assert!(slot.check(ch.now(), None).is_ok());
            let mut io = settle_peer(io, &mut buf).await;
            let wire = async { read_post(&mut io, &mut buf).await.is_some() };
            let (reply, posted) = timeout(LIMIT, async { tokio::join!(tx, wire) })
                .await
                .unwrap();
            let receipt = reply.unwrap();
            assert!(!posted);
            assert_eq!(receipt.status, DeliveryStatus::Uncertain);
            assert!(receipt.delivered_text.is_empty());
            assert!(receipt.message_ids.is_empty());
            assert!(slot.check(ch.now(), None).is_ok());
            assert!(!slot.revoked_token().is_cancelled());
            let mut tx = ch.send_with_receipt(&message, None);
            assert!(futures_util::poll!(&mut tx).is_pending());
            let (mut io, _) = timeout(LIMIT, listener.accept()).await.unwrap().unwrap();
            let wire = async {
                let body = timeout(LIMIT, read_post(&mut io, &mut buf))
                    .await
                    .unwrap()
                    .expect("follow-up POST");
                assert_eq!(body.get("msg_seq").and_then(Value::as_u64), Some(2));
                assert_eq!(body.get("content").and_then(Value::as_str), Some("fixture"));
            };
            let (reply, ()) = timeout(LIMIT, async { tokio::join!(tx, wire) })
                .await
                .unwrap();
            assert_eq!(reply.unwrap().status, DeliveryStatus::Delivered);
        }
    }
}

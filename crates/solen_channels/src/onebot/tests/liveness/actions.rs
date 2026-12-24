use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use solen_core::error::{ErrorKind, SolenError};
use solen_core::ports::{ReadinessProbe as _, ReverseWsIngressPort as _, WsFrameSender};
use tokio::sync::mpsc;
use tokio::time::timeout;

use super::{StreamOutcome, TestClock, build_channel, check_stream};
use crate::onebot::envelope::parse_onebot_http_response;
use crate::onebot::protocol::{OneBotFrame, parse_onebot_frame};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expected {
    Success,
    Failure,
    Invalid,
}

fn cases() -> Vec<(Value, Expected)> {
    use Expected::{Failure, Invalid, Success};
    let mut out = Vec::new();
    for (status, results) in [
        ("ok", [Success, Invalid, Invalid, Invalid]),
        ("async", [Invalid, Failure, Invalid, Invalid]),
        ("failed", [Invalid, Invalid, Failure, Failure]),
    ] {
        for (code, expected) in [0, 1, 1404, -1].into_iter().zip(results) {
            out.push((
                json!({"status":status,"retcode":code,"data":null}),
                expected,
            ));
        }
    }
    out.extend([
        (json!({"status":"failed"}), Invalid),
        (json!({"status":"bad","retcode":0}), Invalid),
        (json!({"status":"ok","retcode":0.0}), Invalid),
        (json!({"status":"failed","retcode":"1404"}), Invalid),
        (json!({"status":"failed","retcode":u64::MAX}), Invalid),
        (json!({"status":"failed","retcode":i64::MAX}), Failure),
        (json!({"status":"failed","retcode":i64::MIN}), Failure),
        (json!({"status":"async","retcode":1,"data":{}}), Invalid),
        (json!({"status":"async","retcode":1}), Failure),
        (json!({"status":"ok","retcode":0,"data":[1]}), Success),
    ]);
    out
}

fn correlated(mut body: Value, echo: &str) -> Value {
    body.as_object_mut()
        .expect("envelope")
        .insert("echo".into(), json!(echo));
    body
}

#[test]
fn http_and_ws_agree_on_envelope_validity() {
    for (body, expected) in cases() {
        let http = parse_onebot_http_response("get_status", body.to_string().as_bytes());
        match expected {
            Expected::Success => assert_eq!(
                http.expect("success").data,
                body.get("data").cloned().unwrap_or_default()
            ),
            Expected::Invalid | Expected::Failure => {
                let err = http.expect_err("synchronous call failed");
                assert_eq!(err.kind(), ErrorKind::Permanent);
                assert_eq!(
                    err.to_string().contains("invalid envelope"),
                    expected == Expected::Invalid,
                    "{body}"
                );
            }
        }
        let frame = parse_onebot_frame(&correlated(body.clone(), "sample").to_string());
        assert!(
            matches!(
                (expected, frame),
                (Expected::Success, OneBotFrame::ApiResponse(_))
                    | (Expected::Failure, OneBotFrame::ApiFailure { .. })
                    | (Expected::Invalid, OneBotFrame::InvalidApiResponse { .. })
            ),
            "{body}"
        );
    }
}

struct Sender(mpsc::UnboundedSender<String>);

impl WsFrameSender for Sender {
    fn send_text(&self, payload: String) -> Result<(), SolenError> {
        self.0.send(payload).expect("outbound action");
        Ok(())
    }
    fn close(&self) {}
}

#[tokio::test]
async fn reverse_ws_resolves_real_echo_before_timeout_without_reviving_bad_frames() {
    for (body, expected) in cases() {
        let clock = Arc::new(TestClock::new(100));
        let mut channel = build_channel(clock.clone());
        channel.config.heartbeat_timeout_secs = 5;
        channel.config.http_timeout_ms = 10000;
        let channel = Arc::new(channel);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let id = channel.on_connected(Arc::new(Sender(tx)));
        clock.set(120);
        assert!(!channel.is_ready());
        let caller = channel.clone();
        let call = tokio::spawn(async move { caller.call_action("get_status", json!({})).await });
        let limit = Duration::from_secs(2);
        let raw = timeout(limit, rx.recv())
            .await
            .expect("deadline")
            .expect("request");
        let request: Value = serde_json::from_str(&raw).expect("JSON");
        let echo = request.get("echo").and_then(Value::as_str).expect("echo");
        let reply = correlated(body.clone(), echo).to_string();
        let task = channel
            .clone()
            .prepare_text_frame(id, reply)
            .expect("route");
        assert!(task.is_none());
        let result = timeout(limit, call)
            .await
            .expect("immediate reply")
            .expect("join");
        assert_result(result, expected, &body);
        assert!(channel.pending_actions.lock().expect("pending").is_empty());
        let valid = expected != Expected::Invalid;
        let metrics = channel.metrics_snapshot();
        assert_eq!(channel.is_ready(), valid, "{body}");
        assert_eq!(
            metrics.last_heartbeat_unix,
            if valid { 120 } else { 100 },
            "{body}"
        );
        assert_eq!((metrics.messages_in, metrics.heartbeats), (0, 0));
        assert_eq!(
            channel
                .bad_frames
                .lock()
                .expect("bad frames")
                .get(&id)
                .copied(),
            (!valid).then_some(1)
        );
    }
}

#[tokio::test]
async fn forward_ws_only_consistent_responses_renew_deadline_and_reset_backoff() {
    futures_util::future::join_all(cases().into_iter().map(|(body, expected)| {
        let stream = if expected == Expected::Invalid {
            StreamOutcome::Timeout
        } else {
            StreamOutcome::NonMessage
        };
        check_stream(correlated(body, "sample"), stream)
    }))
    .await;
}

fn assert_result(result: Result<Value, SolenError>, expected: Expected, body: &Value) {
    if expected == Expected::Success {
        assert_eq!(
            result.expect("success"),
            body.get("data").cloned().unwrap_or_default()
        );
    } else {
        assert_eq!(result.expect_err("failure").kind(), ErrorKind::Permanent);
    }
}

#[test]
fn echo_is_optional_only_on_http_and_retcode_requires_an_i64_literal() {
    let no_echo = r#"{"status":"ok","retcode":0}"#;
    assert!(parse_onebot_http_response("test", no_echo.as_bytes()).is_ok());
    assert_eq!(parse_onebot_frame(no_echo), OneBotFrame::Malformed);
    for echo in [
        json!(null),
        json!(true),
        json!({}),
        json!([]),
        json!(""),
        json!(" "),
        json!(" req"),
        json!("req "),
    ] {
        let raw = json!({"echo":echo,"status":"ok","retcode":0}).to_string();
        assert!(parse_onebot_http_response("test", raw.as_bytes()).is_err());
        assert_eq!(parse_onebot_frame(&raw), OneBotFrame::Malformed);
    }
    for echo in [json!("req"), json!(10001)] {
        let raw = json!({"echo":echo,"status":"ok","retcode":0,"data":{"ok":true}}).to_string();
        let http = parse_onebot_http_response("test", raw.as_bytes()).expect("success");
        assert_eq!(parse_onebot_frame(&raw), OneBotFrame::ApiResponse(http));
    }
    for code in ["-9223372036854775809", "9223372036854775808", "1.0", "1e2"] {
        let raw = format!(r#"{{"echo":"req","status":"failed","retcode":{code}}}"#);
        let err = parse_onebot_http_response("test", raw.as_bytes()).expect_err("invalid code");
        assert!(err.to_string().contains("invalid envelope"));
        assert!(
            matches!(parse_onebot_frame(&raw),OneBotFrame::InvalidApiResponse{echo,..} if echo=="req")
        );
    }
}

#[tokio::test]
async fn forward_ws_correlates_pending_calls_before_their_timeout() {
    use futures_util::{SinkExt as _, StreamExt as _};
    use solen_core::config::OneBotConnectionMode;
    use tokio_tungstenite::tungstenite::Message;
    use tokio_util::sync::CancellationToken;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let clock = Arc::new(TestClock::new(100));
    let mut channel = build_channel(clock.clone());
    channel.config.mode = OneBotConnectionMode::ForwardWs;
    channel.config.ws_url = Some(format!("ws://{}", listener.local_addr().expect("address")));
    channel.config.heartbeat_timeout_secs = 5;
    channel.config.http_timeout_ms = 10000;
    let channel = Arc::new(channel);
    let cancel = CancellationToken::new();
    let worker = channel.clone().spawn_forward_ws(cancel.clone());
    timeout(Duration::from_secs(5), async {
        let (socket, _) = listener.accept().await.expect("connect");
        let mut peer = tokio_tungstenite::accept_async(socket)
            .await
            .expect("upgrade");
        while channel.metrics_snapshot().last_heartbeat_unix != 100 {
            tokio::task::yield_now().await;
        }
        let mut now = 100_i64;
        for (body, expected) in cases() {
            let last = channel.metrics_snapshot().last_heartbeat_unix;
            now = now.saturating_add(7);
            clock.set(now);
            assert!(!channel.is_ready());
            let respond = async {
                let msg = peer.next().await.expect("request").expect("text");
                let request: Value =
                    serde_json::from_str(msg.to_text().expect("text")).expect("JSON");
                let echo = request.get("echo").and_then(Value::as_str).expect("echo");
                peer.send(Message::text(correlated(body.clone(), echo).to_string()))
                    .await
                    .expect("response");
            };
            let (result, ()) = tokio::join!(channel.call_action("get_status", json!({})), respond);
            assert_result(result, expected, &body);
            let valid = expected != Expected::Invalid;
            assert_eq!(channel.is_ready(), valid, "{body}");
            assert_eq!(
                channel.metrics_snapshot().last_heartbeat_unix,
                if valid { now } else { last },
                "{body}"
            );
            assert!(channel.pending_actions.lock().expect("pending").is_empty());
        }
        cancel.cancel();
        worker.await.expect("worker");
    })
    .await
    .expect("all responses resolved before the action timeout");
}

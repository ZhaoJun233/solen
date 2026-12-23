use super::*;
use solen_core::ports::{InboundMessage, SecretStore, WebhookAdmissionRequest};
use std::{
    collections::VecDeque,
    sync::atomic::{AtomicUsize, Ordering::SeqCst},
};

struct Clock;
impl TimeSource for Clock {
    fn now(&self) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::from_timestamp(1_700_000_000, 0).expect("clock")
    }
}

struct Secrets;
impl SecretStore for Secrets {
    fn resolve<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Option<SecretValue>, SolenError>> {
        Box::pin(async { Ok(None) })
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

struct Ingress {
    script: Mutex<VecDeque<Result<Admission, ()>>>,
    calls: AtomicUsize,
    keys: Mutex<Vec<Vec<String>>>,
}
impl InboundDispatchPort for Ingress {
    fn dispatch(&self, _: InboundMessage) -> BoxFuture<'_, Result<(), SolenError>> {
        Box::pin(async {
            Err(SolenError::Internal {
                component: "feishu_test",
                detail: "dispatch unused".into(),
            })
        })
    }
    fn admit_webhook(
        &self,
        req: WebhookAdmissionRequest,
    ) -> BoxFuture<'_, Result<Admission, SolenError>> {
        Box::pin(async move {
            self.calls.fetch_add(1, SeqCst);
            self.keys.lock().expect("keys").push(req.dedup_keys.clone());
            let next = self.script.lock().expect("script").pop_front();
            match next {
                Some(Ok(Admission::Accepted)) => {
                    if let Some(hook) = req.on_admitted {
                        hook.on_admitted();
                    }
                    Ok(Admission::Accepted)
                }
                Some(Ok(outcome)) => Ok(outcome),
                Some(Err(())) => Err(SolenError::Internal {
                    component: "feishu_test",
                    detail: "storage failure".into(),
                }),
                None => panic!("unexpected admission call"),
            }
        })
    }
}

fn deps(ingress: Arc<Ingress>) -> FeishuDeps {
    FeishuDeps {
        clock: Arc::new(Clock),
        secrets: Arc::new(Secrets),
        ingress,
        images: Arc::new(ImageFetcher::new().with_allow_loopback_for_test()),
        budget: GlobalMediaBudget::default(),
    }
}

fn channel(script: &[Result<Admission, ()>]) -> (FeishuChannel, Arc<Ingress>) {
    let ingress = Arc::new(Ingress {
        script: Mutex::new(script.iter().copied().collect()),
        calls: AtomicUsize::default(),
        keys: Mutex::default(),
    });
    let cfg = FeishuConfig {
        enabled: true,
        app_id: Some("app1".into()),
        app_secret_ref: Some("app".into()),
        verification_token_ref: Some("verification".into()),
        allow_unencrypted_verification_token: true,
        bot_open_id: Some("bot".into()),
        max_outbound_chars: 100,
        ..FeishuConfig::default()
    };
    (
        FeishuChannel::new(cfg, deps(ingress.clone())).expect("channel"),
        ingress,
    )
}

fn event(event_id: &str, sender: &str, event_type: &str) -> Value {
    json!({
        "schema": "2.0",
        "header": {
            "event_type": event_type,
            "app_id": "app1",
            "event_id": event_id,
            "token": "test-token"
        },
        "event": {
            "sender": {"sender_type": "user", "sender_id": {"open_id": sender}},
            "message": {
                "message_id": "om1",
                "chat_type": "group",
                "chat_id": "oc1",
                "message_type": "text",
                "content": json!({"text": "hello"}).to_string()
            }
        }
    })
}

#[tokio::test]
async fn shared_admission_maps_accept_duplicate_and_commit_bindings() {
    let (channel, ingress) = channel(&[Ok(Admission::Accepted), Ok(Admission::Duplicate)]);
    let payload = event("ev1", "ou_user", "im.message.receive_v1");
    assert_eq!(
        channel.admit_event(&payload).await,
        Ok(EventVerdict::Accepted)
    );
    assert_eq!(
        channel.admit_event(&payload).await,
        Ok(EventVerdict::Duplicate)
    );
    assert_eq!(ingress.calls.load(SeqCst), 2);
    assert_eq!(
        ingress
            .keys
            .lock()
            .expect("keys")
            .first()
            .map(|keys| { keys.iter().map(String::as_str).collect::<Vec<_>>() }),
        Some(vec!["message:om1", "event:ev1"])
    );
    let binding = channel.binding("feishu:group:oc1", "om1").expect("binding");
    assert_eq!(binding.chat, "oc1");
    assert_eq!(EventVerdict::Accepted.label(), "accepted");
    assert_eq!(EventVerdict::Duplicate.label(), "duplicate");
}

#[tokio::test]
async fn shared_admission_reports_valid_ignores_without_calling_engine() {
    let (channel, ingress) = channel(&[Ok(Admission::Ignored {
        reason: "blocked_principal",
    })]);
    let wrong_type = event("ev1", "ou_user", "im.chat.member.user.added_v1");
    assert_eq!(
        channel.admit_event(&wrong_type).await,
        Ok(EventVerdict::Ignored {
            reason: "ignored_event_type"
        })
    );
    let self_sender = event("ev2", "bot", "im.message.receive_v1");
    assert_eq!(
        channel.admit_event(&self_sender).await,
        Ok(EventVerdict::Ignored {
            reason: "ignored_sender"
        })
    );
    assert_eq!(ingress.calls.load(SeqCst), 0);
    let message = event("ev3", "ou_user", "im.message.receive_v1");
    let verdict = channel.admit_event(&message).await.expect("verdict");
    assert_eq!(verdict, EventVerdict::Ignored { reason: "ignored" });
    assert_eq!(verdict.label(), "ignored");
    assert_eq!(ingress.calls.load(SeqCst), 1);
}

#[tokio::test]
async fn shared_admission_maps_busy_closing_and_storage_errors_to_retryable() {
    let (channel, ingress) = channel(&[
        Ok(Admission::Busy {
            reason: "mailbox_full",
        }),
        Ok(Admission::Closing),
        Err(()),
    ]);
    let payload = event("ev1", "ou_user", "im.message.receive_v1");
    for _ in 0..3 {
        assert_eq!(
            channel.admit_event(&payload).await,
            Err(EventRejection::Retryable)
        );
    }
    assert_eq!(ingress.calls.load(SeqCst), 3);
}

#[test]
fn long_connection_channel_accepts_app_credentials_without_webhook_keys() {
    let ingress = Arc::new(Ingress {
        script: Mutex::default(),
        calls: AtomicUsize::default(),
        keys: Mutex::default(),
    });
    let long_connection = FeishuConfig {
        enabled: true,
        mode: FeishuConnectionMode::LongConnection,
        app_id: Some("app1".into()),
        app_secret_ref: Some("app".into()),
        ..FeishuConfig::default()
    };
    assert!(FeishuChannel::new(long_connection, deps(ingress.clone())).is_ok());
    let webhook_without_keys = FeishuConfig {
        mode: FeishuConnectionMode::Webhook,
        ..FeishuConfig::default()
    };
    assert!(FeishuChannel::new(webhook_without_keys, deps(ingress)).is_err());
}

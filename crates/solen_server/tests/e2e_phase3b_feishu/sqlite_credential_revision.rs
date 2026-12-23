use super::*;
use solen_channels::{FeishuChannel, FeishuDeps, media::GlobalMediaBudget};
use solen_core::ports::{InboundDispatchPort, InboundMessage, SecretStore};

#[derive(Default)]
struct Service {
    issued: AtomicUsize,
    old_used: AtomicUsize,
    entered: Notify,
    release: Notify,
}
impl InboundDispatchPort for Service {
    fn dispatch(&self, _: InboundMessage) -> BoxFuture<'_, Result<(), SolenError>> {
        panic!("dispatch must not be used")
    }
}
impl ImageFetchPort for Service {
    fn fetch_image<'a>(
        &'a self,
        _: &'a str,
        _: usize,
    ) -> BoxFuture<'a, Result<BoundedImage, ImageFetchError>> {
        panic!("image fetch must not be used")
    }
}
impl SyntheticApi for Service {
    fn respond<'a>(
        &'a self,
        path: &'a str,
        _: Option<&'a Value>,
        token: Option<&'a SecretValue>,
    ) -> BoxFuture<'a, Result<(StatusCode, Value), SolenError>> {
        Box::pin(async move {
            if path.ends_with("/internal") {
                let n = self.issued.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    self.entered.notify_one();
                    self.release.notified().await;
                }
                Ok((
                    StatusCode::OK,
                    json!({"code":0,"tenant_access_token":if n==0{"old"}else{"fresh"},"expire":600}),
                ))
            } else {
                assert_eq!(path, "/open-apis/bot/v3/info");
                if token.is_some_and(|value| value.expose() == "old") {
                    self.old_used.fetch_add(1, Ordering::SeqCst);
                }
                Ok((
                    StatusCode::OK,
                    json!({"code":0,"bot":{"open_id":"ou_fixture"}}),
                ))
            }
        })
    }
}
async fn run(op: &str) {
    let dir = TempDir::new().unwrap();
    let mut cfg = config(dir.path());
    let mut opt = options();
    opt.master_key = solen_storage::MasterKeySource::Explicit(
        aster_forge_crypto::MasterKey::new("synthetic-master-key-10001-abcdef0123456789").unwrap(),
    );
    let store = Arc::new(
        SolenStorage::open_with_options(&cfg.storage, Arc::new(SystemClock), opt)
            .await
            .unwrap(),
    );
    cfg.channels.feishu.app_secret_ref = Some("fixture".into());
    store
        .put("fixture", &SecretValue::new("initial"), 10)
        .await
        .unwrap();
    let service = Arc::new(Service::default());
    let mut channel = FeishuChannel::new(
        cfg.channels.feishu.clone(),
        FeishuDeps {
            clock: Arc::new(SystemClock),
            secrets: store.clone(),
            images: service.clone(),
            ingress: service.clone(),
            budget: GlobalMediaBudget::default(),
        },
    )
    .unwrap();
    channel.use_synthetic_api(service.clone());
    let mut pending = Box::pin(channel.refresh_bot(None));
    tokio::select! {
        () = service.entered.notified() => {}
        _ = &mut pending => panic!("refresh completed before barrier"),
        () = tokio::time::sleep(Duration::from_secs(1)) => panic!("refresh did not start"),
    }
    if op != "rotate" {
        store.delete("fixture").await.unwrap();
        assert!(store.resolve("fixture").await.unwrap().is_none());
    }
    if op != "delete" {
        let value = if op == "aba" { "initial" } else { "second" };
        store
            .put("fixture", &SecretValue::new(value), 11)
            .await
            .unwrap();
        assert!(
            store
                .resolve("fixture")
                .await
                .unwrap()
                .is_some_and(|current| current.expose() == value)
        );
    }
    service.release.notify_one();
    let first = timeout(Duration::from_millis(500), pending)
        .await
        .unwrap()
        .is_ok();
    let second = timeout(Duration::from_millis(500), channel.refresh_bot(None))
        .await
        .unwrap()
        .is_ok();
    let issued = service.issued.load(Ordering::SeqCst);
    let old_used = service.old_used.load(Ordering::SeqCst);
    drop(channel);
    Arc::into_inner(store)
        .unwrap()
        .checkpoint_and_close()
        .await
        .unwrap();
    assert_eq!(old_used, 0);
    assert!(!first);
    assert_eq!(second, op != "delete");
    assert_eq!(issued, if op == "delete" { 1 } else { 2 });
}
#[tokio::test]
async fn credential_write_delete_restore_invalidates_inflight_token_refresh() {
    for op in ["aba", "delete", "rotate"] {
        run(op).await;
    }
}

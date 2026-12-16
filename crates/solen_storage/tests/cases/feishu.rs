use super::{
    Arc, ArchivedPolicy, EnvOverrides, MigrationMode, PortPolicy, SecretStore, StorageOpenOptions,
    SystemClock, UnreadableSecretPolicy, fixture, fs, load_config_file, migrate_from_botagent,
    open, run, scalar,
};

const LEGACY: &str = r#"PRAGMA user_version=20;
CREATE TABLE settings(json TEXT,updated_unix INTEGER);
INSERT INTO settings VALUES('{"FeishuEnabled":true,"FeishuAppId":" db_app ","FeishuApiBase":"https://open.larksuite.com"}',1);
CREATE TABLE secrets(name TEXT PRIMARY KEY,value TEXT,updated_unix INTEGER);
INSERT INTO secrets VALUES('feishuAppSecret','fixture-db-hidden',1),('feishuEncryptKey','fixture-key-hidden',1),('feishuVerificationToken','enc:fixture-unreadable',1);
CREATE TABLE feishu_webhook_dedup(event_key TEXT PRIMARY KEY,seen_unix INTEGER);
INSERT INTO feishu_webhook_dedup VALUES('event:legacy',1234);"#;

#[tokio::test]
async fn env_overrides_settings_and_only_valid_credentials_are_referenced() {
    let (root, mut spec) = fixture(LEGACY).await;
    let env = root.path().join("synthetic.env");
    fs::write(&env, "BOTAGENT_FEISHU=false\nBOTAGENT_FEISHU_APP_ID=' env_app '\nBOTAGENT_FEISHU_API_BASE=https://open.feishu.cn.example.com\nBOTAGENT_FEISHU_APP_SECRET=fixture-env-hidden\nBOTAGENT_FEISHU_ENCRYPT_KEY='   '\nBOTAGENT_FEISHU_LONG_CONNECTION=1\n").expect("env");
    spec.source_env = Some(env);
    let dry = run(&spec).await.expect("dry");
    assert_eq!(
        dry.env_mapping.retired_keys,
        ["BOTAGENT_FEISHU_LONG_CONNECTION"]
    );
    assert!(dry.env_mapping.unknown_keys.is_empty());
    assert_eq!(
        dry.warnings
            .iter()
            .filter(|w| w.code == "legacy_channel_setting_conflict" && w.scope.ends_with(":.env"))
            .count(),
        4
    );
    assert!(
        !dry.warnings
            .iter()
            .any(|w| w.code == "feishu_requires_webhook_cutover")
    );
    assert!(
        dry.warnings
            .iter()
            .any(|w| w.code == "untrusted_custom_endpoint_requires_explicit_opt_in")
    );
    spec.mode = MigrationMode::Apply;
    assert!(matches!(
        run(&spec).await,
        Err(super::Error::UnsupportedSecretEnvelope { .. })
    ));
    migrate_from_botagent(
        &spec,
        ArchivedPolicy::default(),
        UnreadableSecretPolicy::SkipAndWarn,
        Arc::new(SystemClock),
        StorageOpenOptions::default(),
    )
    .await
    .expect("apply");
    let path = spec.output_dir.join("config.toml");
    let cfg = load_config_file(
        Some(&path),
        &EnvOverrides::default(),
        PortPolicy::RequireExplicitPort,
    )
    .expect("config")
    .channels
    .feishu;
    assert!(
        !cfg.enabled && !cfg.allow_custom_endpoints && !cfg.allow_unencrypted_verification_token
    );
    assert_eq!(cfg.app_id.as_deref(), Some("env_app"));
    assert_eq!(cfg.api_base, "https://open.feishu.cn");
    assert_eq!(cfg.app_secret_ref.as_deref(), Some("${FEISHU_APP_SECRET}"));
    assert_eq!(cfg.encrypt_key_ref.as_deref(), Some("feishuEncryptKey"));
    assert!(cfg.verification_token_ref.is_none());
    for file in [path, spec.output_dir.join("migration-report.json")] {
        let text = fs::read_to_string(file).expect("artifact");
        for marker in [
            "fixture-env-hidden",
            "fixture-db-hidden",
            "fixture-key-hidden",
            "fixture-unreadable",
        ] {
            assert!(!text.contains(marker));
        }
    }
    let store = open(&spec).await;
    assert!(
        store
            .resolve("feishuEncryptKey")
            .await
            .expect("resolve")
            .is_some()
    );
    assert_eq!(scalar(&store,"SELECT count(*) FROM inbound_dedup WHERE channel_kind='feishu' AND event_key='event:legacy' AND seen_unix=1234").await,1);
    assert_eq!(
        scalar(
            &store,
            "SELECT count(*) FROM secrets WHERE envelope LIKE '%hidden%'"
        )
        .await,
        0
    );
    store.checkpoint_and_close().await.expect("close");
}

#[tokio::test]
async fn db_fallback_requires_explicit_cutover_even_with_all_credentials() {
    let (root, mut spec) = fixture(LEGACY).await;
    let env = root.path().join("synthetic.env");
    fs::write(
        &env,
        "BOTAGENT_FEISHU='  '\nBOTAGENT_FEISHU_VERIFICATION_TOKEN=fixture-env-hidden\n",
    )
    .expect("env");
    spec.source_env = Some(env);
    spec.mode = MigrationMode::Apply;
    let report = migrate_from_botagent(
        &spec,
        ArchivedPolicy::default(),
        UnreadableSecretPolicy::SkipAndWarn,
        Arc::new(SystemClock),
        StorageOpenOptions::default(),
    )
    .await
    .expect("apply");
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.code == "feishu_requires_webhook_cutover")
    );
    let cfg = load_config_file(
        Some(&spec.output_dir.join("config.toml")),
        &EnvOverrides::default(),
        PortPolicy::RequireExplicitPort,
    )
    .expect("config")
    .channels
    .feishu;
    assert!(!cfg.enabled && !cfg.allow_custom_endpoints);
    assert_eq!(cfg.app_id.as_deref(), Some("db_app"));
    assert_eq!(cfg.api_base, "https://open.larksuite.com");
    assert_eq!(cfg.app_secret_ref.as_deref(), Some("feishuAppSecret"));
    assert_eq!(
        cfg.verification_token_ref.as_deref(),
        Some("${FEISHU_VERIFICATION_TOKEN}")
    );
}

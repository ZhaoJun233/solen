use super::{
    EnvOverrides, MigrationMode, PortPolicy, fixture, fs, load_config_file, open, run, scalar,
};

const LEGACY: &str = r#"PRAGMA user_version=20;
CREATE TABLE settings(json TEXT,updated_unix INTEGER);
INSERT INTO settings VALUES('{"OfficialEnabled":true,"OfficialSandbox":true,"OfficialAppId":" db_app "}',1);
CREATE TABLE secrets(name TEXT PRIMARY KEY,value TEXT,updated_unix INTEGER);
INSERT INTO secrets VALUES('officialAppSecret','fixture-db-hidden',1);"#;

#[tokio::test]
async fn official_cutover_never_imports_db_file_or_untrusted_origins() {
    for override_db in [false, true] {
        let (root, mut spec) = fixture(LEGACY).await;
        let env = root.path().join("synthetic.env");
        let values = if override_db {
            "BOTAGENT_OFFICIAL=false
BOTAGENT_OFFICIAL_SANDBOX=0
BOTAGENT_OFFICIAL_APP_ID=' env_app '
BOTAGENT_OFFICIAL_APP_SECRET=fixture-env-hidden
BOTAGENT_OFFICIAL_API_BASE=https://api.sgroup.qq.com
BOTAGENT_OFFICIAL_TOKEN_URL=https://bots.qq.com/app/getAppAccessToken"
        } else {
            "BOTAGENT_OFFICIAL_APP_SECRET='   '
BOTAGENT_OFFICIAL_API_BASE=https://api.bot.qq.com.example.com
BOTAGENT_OFFICIAL_TOKEN_URL=https://api.sgroup.qq.com/token"
        };
        fs::write(
            &env,
            format!(
                "{values}
BOTAGENT_OFFICIAL_APP_SECRET_FILE=fixture-file-hidden
BOTAGENT_OFFICIAL_PLUGINS_DIR=retired
BOTAGENT_OFFICIAL_PLUGIN_RELEASE_PREFIX=retired
BOTAGENT_OFFICIAL_RELEASES_ROOT=retired
"
            ),
        )
        .expect("env");
        spec.source_env = Some(env);
        spec.mode = MigrationMode::Apply;
        let report = run(&spec).await.expect("apply");
        assert_eq!(report.env_mapping.retired_keys.len(), 4);
        assert!(report.env_mapping.unknown_keys.is_empty());
        let count = |code: &str| report.warnings.iter().filter(|w| w.code == code).count();
        for code in [
            "qq_official_requires_webhook_cutover",
            "qq_official_sandbox_legacy_compat",
        ] {
            assert_eq!(count(code), usize::from(!override_db));
        }
        assert_eq!(
            count("legacy_channel_setting_conflict"),
            if override_db { 3 } else { 0 }
        );
        assert_eq!(
            count("untrusted_custom_endpoint_requires_explicit_opt_in"),
            if override_db { 0 } else { 2 }
        );
        let path = spec.output_dir.join("config.toml");
        let q = load_config_file(
            Some(&path),
            &EnvOverrides::default(),
            PortPolicy::RequireExplicitPort,
        )
        .expect("config")
        .channels
        .qq_official;
        assert!(!q.enabled && !q.allow_custom_endpoints);
        assert_eq!(q.sandbox, !override_db);
        assert_eq!(
            q.app_id.as_deref(),
            Some(if override_db { "env_app" } else { "db_app" })
        );
        assert_eq!(
            q.client_secret_ref.as_deref(),
            override_db.then_some("${QQ_OFFICIAL_CLIENT_SECRET}")
        );
        assert_eq!(
            q.api_base,
            if override_db {
                "https://api.sgroup.qq.com"
            } else {
                "https://api.bot.qq.com"
            }
        );
        assert_eq!(
            q.token_url,
            if override_db {
                "https://bots.qq.com/app/getAppAccessToken"
            } else {
                "https://api.bot.qq.com/app/getAppAccessToken"
            }
        );
        for file in [path, spec.output_dir.join("migration-report.json")] {
            let text = fs::read_to_string(file).expect("artifact");
            assert!(!text.contains("-hidden") && !text.contains("qq.com.example.com"));
        }
        let store = open(&spec).await;
        assert_eq!(
            scalar(
                &store,
                "SELECT count(*) FROM secrets WHERE name='officialAppSecret'"
            )
            .await,
            0
        );
        store.checkpoint_and_close().await.expect("close");
    }
}

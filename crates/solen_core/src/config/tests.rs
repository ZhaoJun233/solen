use super::{
    ConfigError, EnvOverrides, LogLevel, LogOutputConfig, LoggingSettings, PortPolicy,
    ServerConfig, SolenConfig,
};
use std::path::PathBuf;

#[test]
fn default_config_is_valid_and_loopback() {
    let cfg = SolenConfig::default();
    assert_eq!(cfg.server.bind_host, "127.0.0.1");
    assert_eq!(cfg.server.port, 18_245);
    assert_eq!(
        cfg.server
            .socket_addr()
            .expect("ipv4 socket addr")
            .to_string(),
        "127.0.0.1:18245"
    );
    assert_eq!(
        cfg.storage.database_path(),
        PathBuf::from("./data/solen.db")
    );
    assert!(
        cfg.validate_with_policy(PortPolicy::RequireExplicitPort)
            .is_ok()
    );
}

#[test]
fn socket_addr_handles_ipv6_canonically() {
    let server = ServerConfig {
        bind_host: "::1".to_owned(),
        port: 19_456,
        ..ServerConfig::default()
    };
    let addr = server.socket_addr().expect("ipv6 socket addr");
    assert!(addr.is_ipv6());
    assert_eq!(addr.to_string(), "[::1]:19456");
}

#[test]
fn env_overrides_and_validation() {
    let env = EnvOverrides {
        bind_host: Some("::1".to_owned()),
        port: Some("19000".to_owned()),
        data_dir: Some("/tmp/solen-test".to_owned()),
        log_level: Some("debug".to_owned()),
        ..EnvOverrides::default()
    };
    let loaded = SolenConfig::default()
        .finalize(&env, PortPolicy::RequireExplicitPort)
        .expect("valid config");
    assert_eq!(loaded.server.bind_host, "::1");
    assert_eq!(loaded.server.port, 19_000);
    assert_eq!(
        loaded.server.socket_addr().expect("ipv6 addr").to_string(),
        "[::1]:19000"
    );
    assert_eq!(loaded.logging.level, LogLevel::Debug);

    let bad_env = EnvOverrides {
        port: Some("not-a-port".to_owned()),
        ..EnvOverrides::default()
    };
    assert!(matches!(
        SolenConfig::default().finalize(&bad_env, PortPolicy::RequireExplicitPort),
        Err(ConfigError::InvalidEnv {
            name: "SOLEN_PORT",
            ..
        })
    ));
}

#[test]
fn zero_port_and_empty_logging_fail_closed() {
    let env = EnvOverrides {
        port: Some("0".to_owned()),
        ..EnvOverrides::default()
    };
    assert_eq!(
        SolenConfig::default().finalize(&env, PortPolicy::RequireExplicitPort),
        Err(ConfigError::ZeroPortNotAllowed)
    );
    assert!(
        SolenConfig::default()
            .finalize(&env, PortPolicy::AllowEphemeral)
            .is_ok()
    );

    let empty_log = SolenConfig {
        logging: LoggingSettings {
            outputs: Vec::new(),
            ..LoggingSettings::default()
        },
        ..SolenConfig::default()
    };
    assert_eq!(
        empty_log.validate_with_policy(PortPolicy::RequireExplicitPort),
        Err(ConfigError::EmptyLogOutputs)
    );

    let empty_file = SolenConfig {
        logging: LoggingSettings {
            outputs: vec![LogOutputConfig::File {
                path: PathBuf::new(),
                format: super::LogFormat::Json,
                rotation: super::LogRotation::Daily,
                retention: None,
            }],
            ..LoggingSettings::default()
        },
        ..SolenConfig::default()
    };
    assert_eq!(
        empty_file.validate_with_policy(PortPolicy::RequireExplicitPort),
        Err(ConfigError::EmptyLogFilePath)
    );
}

#[test]
fn tools_and_mcp_config_enforce_fail_closed_defaults_and_serde_validation() {
    let cfg = SolenConfig::default();
    assert!(cfg.tools.mcp_servers.is_empty());
    assert_eq!(cfg.tools.max_output_bytes, 24 * 1024);
    assert_eq!(cfg.tools.default_timeout_ms, 15_000);
    assert_eq!(cfg.engine.max_tool_rounds, 6);
    assert_eq!(cfg.engine.turn_budget_secs, 60);
    assert_eq!(cfg.engine.max_read_tool_concurrency, 4);

    // Minimal MCP config omits allowed_tools -> must default to empty (Fail-Closed).
    let mcp_json = r#"{
            "id": "docs",
            "transport": {
                "kind": "streamable_http",
                "url": "https://mcp.example.com/rpc"
            }
        }"#;
    let parsed: super::McpServerConfig = serde_json::from_str(mcp_json).expect("valid mcp config");
    assert!(parsed.allowed_tools.is_empty());
    assert!(parsed.read_only_tools.is_empty());
    assert!(parsed.enabled);

    // Unknown field rejected by deny_unknown_fields.
    assert!(
            serde_json::from_str::<super::McpServerConfig>(
                r#"{"id":"docs","unknown":true,"transport":{"kind":"streamable_http","url":"https://mcp.example.com"}}"#
            )
            .is_err()
        );
    // Invalid ToolName inside allowed_tools rejected at serde boundary.
    assert!(
            serde_json::from_str::<super::McpServerConfig>(
                r#"{"id":"docs","allowed_tools":["../bad"],"transport":{"kind":"streamable_http","url":"https://mcp.example.com"}}"#
            )
            .is_err()
        );

    // Duplicate MCP server IDs and invalid engine rounds fail validation.
    let mut dup_cfg = SolenConfig::default();
    dup_cfg.tools.mcp_servers.push(parsed.clone());
    dup_cfg.tools.mcp_servers.push(parsed);
    assert!(matches!(
        dup_cfg.validate_with_policy(PortPolicy::RequireExplicitPort),
        Err(ConfigError::InvalidToolsSetting { .. })
    ));

    let mut bad_rounds = SolenConfig::default();
    bad_rounds.engine.max_tool_rounds = 13;
    assert!(matches!(
        bad_rounds.validate_with_policy(PortPolicy::RequireExplicitPort),
        Err(ConfigError::InvalidEngineSetting { .. })
    ));
}

#[test]
fn control_settings_are_bounded_and_redacted() {
    let env = EnvOverrides {
        control_token_ref: Some("test-key".into()),
        control_token: Some("test-token".into()),
        ..Default::default()
    };
    let mut config = SolenConfig::default();
    config.apply_env(&env).expect("overrides");
    assert_eq!(config.server.control_token_ref.as_deref(), Some("test-key"));
    assert!(!format!("{env:?}{config:?}").contains("test-"));
    assert!(
        !serde_json::to_string(&config)
            .expect("config")
            .contains("test-token")
    );
    for size in [4095, 4096, 65536, 1_048_576, 1_048_577] {
        config.server.max_api_body_bytes = size;
        assert_eq!(
            config
                .validate_with_policy(PortPolicy::RequireExplicitPort)
                .is_ok(),
            (4096..=1_048_576).contains(&size)
        );
    }
    for size in [15, 16, 1024, 1025] {
        assert_eq!(
            super::valid_control_token(&"a".repeat(size)),
            (16..=1024).contains(&size)
        );
    }
    for bad in [
        " test-token-10001",
        "test-token-10001 ",
        "test-token-10\t001",
        "test-token-10\0abc",
    ] {
        assert!(!super::valid_control_token(bad));
    }
}

#[test]
fn reverse_ws_route_must_be_literal_and_disjoint_from_control_routes() {
    for path in [
        "/api",
        "/api/v1",
        "/api/v1/ws",
        "/healthz",
        "/readyz",
        "/metrics",
        "/web/assets",
        "/web/assets/main.js",
        "/ws/{id}",
        "/ws/{*tail}",
        "/ws/:id",
        "/ws/*",
        "/ws/}",
        "/ws?x",
        " /ws",
        "/../metrics",
    ] {
        let ob = super::OneBotV11Config {
            reverse_ws_path: path.into(),
            ..Default::default()
        };
        assert!(super::validate_onebot_v11(&ob).is_err(), "{path}");
    }
    assert!(super::validate_onebot_v11(&super::OneBotV11Config::default()).is_ok());
}

#[test]
fn configured_credentials_require_valid_references_before_start_or_reload() {
    for (reference, valid) in [
        ("", false),
        (" \t", false),
        (" ${BAD-NAME} ", false),
        ("${KEY}suffix", false),
        (" ${KEY_1} ", true),
        ("db-key", true),
    ] {
        for settings in [
            serde_json::json!({"providers":[{
                "id":"mock", "kind":"openai", "base_url":"https://example.com",
                "default_model":"test", "api_key_ref":reference
            }]}),
            serde_json::json!({"channels":{"onebot_v11":{"access_token_ref":reference}}}),
            serde_json::json!({"tools":{"builtin":{"websearch":{"api_key_ref":reference}}}}),
            serde_json::json!({"tools":{"mcp_servers":[{"id":"test","transport":{
                "kind":"streamable_http", "url":"https://example.com", "bearer_token_ref":reference
            }}]}}),
            serde_json::json!({"tools":{"mcp_servers":[{"id":"test","transport":{
                "kind":"stdio", "command":"test", "env_secret_refs":{"KEY":reference}
            }}]}}),
        ] {
            let config: SolenConfig = serde_json::from_value(settings).expect("config");
            let result = config.validate_with_policy(PortPolicy::RequireExplicitPort);
            assert_eq!(result.is_ok(), valid, "{result:?}");
        }
    }
}

#[test]
fn provider_authorities_and_all_candidates_are_checked_before_start() {
    let config = |id: &str, url: &str, model: Option<&str>| {
        serde_json::from_value::<SolenConfig>(serde_json::json!({
            "providers":[{"id":id,"kind":"openai","base_url":url,"default_model":"fallback"}],
            "models":{"default":[{"provider_id":id,"model":model},{"provider_id":id,"model":"valid"}]}
        })).expect("config")
    };
    let check = |cfg: SolenConfig| cfg.validate_with_policy(PortPolicy::RequireExplicitPort);
    let valid = "https://example.com/v1";
    for url in [
        valid,
        "https://example.com/v1/",
        "https://example.com/v1?api-version=demo&value=a%23b%2Fc",
        "https://example.com/v1/chat/completions?api-version=demo",
        "http://localhost:8080",
        "https://[::1]:443/v1",
        "http://127.0.0.1",
    ] {
        let cfg = config("mock", url, None);
        let endpoint = cfg.providers.first().expect("endpoint");
        let chain = cfg.models.get("default").expect("route");
        assert_eq!(
            chain.first().expect("implicit").resolve_model(endpoint),
            Some("fallback")
        );
        assert_eq!(
            chain.last().expect("explicit").resolve_model(endpoint),
            Some("valid")
        );
        check(cfg).expect("valid route");
    }
    for suffix in ["#section", "#"] {
        let cfg = config(
            "mock",
            &format!("{valid}?tenant=private-query{suffix}"),
            None,
        );
        assert!(!format!("{:?}", cfg.providers).contains("private-query"));
        let error = check(cfg).expect_err("fragment").to_string();
        assert!(error.contains("fragment") && !error.contains("private-query"));
    }
    for url in [
        "http:///v1",
        "http://:80",
        "http://example.com:bad/v1",
        "http://localhost:65536",
        "http://localhost:",
        "http://[broken]",
        "http://999.0.0.1",
        "https://a b",
        "https://a..b",
        "http://[::1]:+80",
    ] {
        assert!(
            matches!(
                check(config("mock", url, None)),
                Err(ConfigError::InvalidProvider { .. })
            ),
            "{url}"
        );
    }
    for bad in [
        config(" mock", valid, None),
        config("mock ", valid, None),
        config("mock", valid, Some("")),
        config("mock", valid, Some(" \t")),
    ] {
        assert!(matches!(
            check(bad),
            Err(ConfigError::InvalidProvider { .. })
        ));
    }
}

#[test]
fn special_url_numeric_tails_require_canonical_ipv4() {
    for host in [
        "api.123",
        "api.0129.",
        "api.0xff",
        "api.0X",
        "user@example.com",
        "example.com:0",
    ] {
        let url = format!("https://{host}/v1?tenant=private-query");
        let error = super::validate_provider_base_url(&url).expect_err("invalid authority");
        assert!(!format!("{error:?}").contains("private-query"));
    }
    for host in ["example.com", "api.123abc", "127.0.0.1:8080", "[::1]:443"] {
        super::validate_provider_base_url(&format!("https://{host}/v1?value=a%23b"))
            .expect("valid authority");
    }
}

#[test]
fn gemini_operations_lock_defaults_and_all_candidates_without_query_disclosure() {
    let check = |path: &str, default: &str, model: &str| {
        let config: SolenConfig = serde_json::from_value(serde_json::json!({
            "providers":[{"id":"mock","kind":"gemini","base_url":format!("https://example.com/gateway/{path}"),"default_model":default}],
            "models":{"default":[{"provider_id":"mock"},{"provider_id":"mock","model":model}]}
        })).expect("config");
        SolenConfig::validate_provider_routes(&config.providers, &config.models)
    };
    let fixed = "v1beta/models/test:streamGenerateContent/?tenant=private-query&alt=sse";
    check(fixed, "test", "test").expect("matching fixed model");
    check(
        "v1beta?next=/models/a:generateContent&%61lt=%73se",
        "test",
        "second",
    )
    .expect("base prefix permits overrides");
    for result in [
        check(fixed, "test", "second"),
        check(fixed, "second", "test"),
    ] {
        let error = result.expect_err("lock conflict").to_string();
        assert!(error.contains("locked") && !error.contains("private-query"));
    }
    for path in [
        "models/test:generateContent/",
        "models/test%3AgenerateContent",
        "models/:streamGenerateContent",
        "models/test:streamGenerateContent?alt=json",
        "v1beta?alt=sse&%61lt=json",
        "v1beta?alt=",
        "models/test:generateContent/%2e",
    ] {
        let error = check(&format!("{path}?tenant=private-query"), "test", "test")
            .expect_err("invalid endpoint");
        assert!(!format!("{error:?}").contains("private-query"));
    }
}

#[test]
fn padded_provider_database_key_is_not_a_different_reference() {
    let config: SolenConfig = serde_json::from_value(serde_json::json!({"providers":[{
        "id":"mock", "kind":"openai", "base_url":"https://example.com",
        "default_model":"test", "api_key_ref":" db-key "
    }]}))
    .expect("config");
    assert!(matches!(
        config.validate_with_policy(PortPolicy::RequireExplicitPort),
        Err(ConfigError::InvalidProvider { .. })
    ));
}

#[test]
fn onebot_config_debug_redacts_token_and_enforces_fail_closed_validation() {
    let mut cfg = SolenConfig::default();
    cfg.channels.onebot_v11.enabled = true;
    cfg.channels.onebot_v11.mode = super::OneBotConnectionMode::ReverseWs;
    cfg.channels.onebot_v11.access_token_ref = None;
    assert!(matches!(
        cfg.validate_with_policy(PortPolicy::RequireExplicitPort),
        Err(ConfigError::InvalidChannelSetting { .. })
    ));

    cfg.channels.onebot_v11.access_token_ref = Some("secret-onebot-tok-10001".to_owned());
    assert!(
        cfg.validate_with_policy(PortPolicy::RequireExplicitPort)
            .is_ok()
    );
    let dbg = format!("{:?}", cfg.channels.onebot_v11);
    assert!(dbg.contains("<configured>"));
    assert!(!dbg.contains("secret-onebot-tok-10001"));

    // Forward WS requires ws:// or wss:// and forbids embedded credentials.
    cfg.channels.onebot_v11.mode = super::OneBotConnectionMode::ForwardWs;
    cfg.channels.onebot_v11.ws_url = Some("ws://user:pass@127.0.0.1:3001".to_owned());
    assert!(matches!(
        cfg.validate_with_policy(PortPolicy::RequireExplicitPort),
        Err(ConfigError::InvalidChannelSetting { .. })
    ));
    cfg.channels.onebot_v11.ws_url = Some("ws://127.0.0.1:3001".to_owned());
    assert!(
        cfg.validate_with_policy(PortPolicy::RequireExplicitPort)
            .is_ok()
    );

    // Conversation pacing override enforces conservative bounds and deny_unknown_fields.
    let valid_pacing = super::ConversationPacingOverride::parse_json(
            r#"{"debounce_ms":250,"interjection_enabled":true,"interjection_probability":15,"interjection_cooldown_secs":45}"#,
        )
        .expect("valid pacing override");
    assert_eq!(valid_pacing.debounce_ms, Some(250));
    assert!(
        super::ConversationPacingOverride::parse_json(r#"{"interjection_probability":50}"#)
            .is_err()
    );
    assert!(
        super::ConversationPacingOverride::parse_json(r#"{"interjection_cooldown_secs":10}"#)
            .is_err()
    );
    assert!(super::ConversationPacingOverride::parse_json(r#"{"unknown":1}"#).is_err());
}

#[test]
fn disabled_webhooks_are_validated_and_enabled_adapters_stay_locked() {
    let mut cfg = SolenConfig::default();
    assert!(cfg.validate_channels().is_ok());
    for path in [
        "/api",
        "/api/v1/items",
        "/web/assets/a",
        "/healthz",
        "/metrics",
        "/readyz",
        "/a/../b",
        "/a//b",
        "/x/{id}",
        "/x%20",
    ] {
        cfg.channels.feishu.webhook_path = path.into();
        assert!(cfg.validate_channels().is_err());
    }
    cfg.channels.feishu.webhook_path = "/hook-a".into();
    cfg.channels.feishu.app_secret_ref = Some("${BAD-NAME}".into());
    assert!(cfg.validate_channels().is_err());
    cfg.channels.feishu.app_secret_ref = Some("${TEST_SECRET}".into());
    cfg.channels.feishu.encrypt_key_ref = Some("test-key".into());
    cfg.channels.feishu.app_id = Some("app".into());
    cfg.channels.qq_official.app_id = Some("app".into());
    cfg.channels.qq_official.client_secret_ref = Some("test-client".into());
    let debug = format!("{:?}", cfg.channels);
    for raw in ["TEST_SECRET", "test-key", "test-client"] {
        assert!(!debug.contains(raw));
    }
    cfg.channels.qq_official.webhook_deadline_ms = 2901;
    assert!(cfg.validate_channels().is_err());
    cfg.channels.qq_official.webhook_deadline_ms = 2900;
    cfg.channels.qq_official.token_url = "https://api.bot.qq.com.example.com/token".into();
    assert!(cfg.validate_channels().is_err());
    cfg.channels.qq_official.allow_custom_endpoints = true;
    assert!(cfg.validate_channels().is_ok());
    cfg.channels.feishu.enabled = true;
    cfg.engine.inbound_dedup_ttl_secs = 28_799;
    assert!(cfg.validate_channels().is_err());
    cfg.engine.inbound_dedup_ttl_secs = 28_800;
    assert!(cfg.validate_channels().is_ok());
    cfg.channels.feishu.allow_unencrypted_verification_token = true;
    assert!(cfg.validate_channels().is_err());
    cfg.channels.feishu.encrypt_key_ref = None;
    assert!(cfg.validate_channels().is_err());
    cfg.channels.feishu.verification_token_ref = Some("token".into());
    assert!(cfg.validate_channels().is_ok());
    cfg.channels.feishu.enabled = false;
    cfg.channels.qq_official.enabled = true;
    cfg.engine.inbound_dedup_ttl_secs = 7199;
    assert!(cfg.validate_channels().is_err());
    cfg.engine.inbound_dedup_ttl_secs = 7200;
    cfg.validate_channels().expect("QQ retention floor");
    let reference = cfg.channels.qq_official.client_secret_ref.take();
    assert!(cfg.validate_channels().is_err());
    cfg.channels.qq_official.client_secret_ref = reference;
    cfg.engine.inbound_dedup_ttl_secs = 28_800;
    cfg.channels.feishu.enabled = true;
    cfg.validate_channels().expect("distinct webhook mounts");
    cfg.channels.qq_official.webhook_path = "/hook-a".into();
    assert!(
        cfg.validate_channels()
            .expect_err("conflict")
            .to_string()
            .contains("duplicate")
    );
}

#[test]
fn feishu_mode_defaults_to_webhook_and_parses_long_connection() {
    let legacy: SolenConfig = serde_json::from_str(r#"{"channels":{"feishu":{"enabled":false}}}"#)
        .expect("legacy feishu defaults");
    assert_eq!(
        legacy.channels.feishu.mode,
        super::FeishuConnectionMode::Webhook
    );
    assert_eq!(
        legacy.channels.feishu.resolved_ws_endpoint_url(),
        "https://open.feishu.cn/callback/ws/endpoint"
    );
    assert!(legacy.validate_channels().is_ok());

    let cfg: SolenConfig = serde_json::from_str(
        r#"{"channels":{"feishu":{"mode":"long_connection","ws_endpoint_url":"https://open.feishu.cn/custom/ws","ws_ack_timeout_ms":3000}}}"#,
    )
    .expect("long connection feishu");
    assert_eq!(
        cfg.channels.feishu.mode,
        super::FeishuConnectionMode::LongConnection
    );
    assert_eq!(cfg.channels.feishu.ws_ack_timeout_ms, 3_000);
    assert_eq!(cfg.channels.feishu.ws_max_frame_bytes, 1024 * 1024);
    assert!(cfg.validate_channels().is_ok());

    let serialized = serde_json::to_string(&cfg.channels.feishu).expect("serialize feishu");
    assert!(serialized.contains("\"mode\":\"long_connection\""));
    assert!(
        serde_json::from_str::<SolenConfig>(r#"{"channels":{"feishu":{"mode":"websocket"}}}"#)
            .is_err()
    );
}

#[test]
fn feishu_long_connection_validates_mode_specific_requirements() {
    let mut cfg = SolenConfig::default();
    cfg.channels.feishu.mode = super::FeishuConnectionMode::LongConnection;
    cfg.channels.feishu.enabled = true;
    assert!(cfg.validate_channels().is_err());

    cfg.channels.feishu.app_id = Some("cli_fixture".into());
    cfg.channels.feishu.app_secret_ref = Some("${FEISHU_SECRET}".into());
    assert!(cfg.validate_channels().is_ok());

    // Webhook-only mount validation and plaintext verification opt-in are rejected in this mode.
    cfg.channels.feishu.webhook_path = "/api".into();
    cfg.channels.feishu.allow_unencrypted_verification_token = true;
    assert!(cfg.validate_channels().is_err());
    cfg.channels.feishu.allow_unencrypted_verification_token = false;
    assert!(cfg.validate_channels().is_ok());

    cfg.channels.feishu.ws_endpoint_url = Some("https://example.com/callback/ws/endpoint".into());
    assert!(cfg.validate_channels().is_err());
    cfg.channels.feishu.allow_custom_endpoints = true;
    assert!(cfg.validate_channels().is_ok());
    cfg.channels.feishu.ws_endpoint_url = Some("http://open.feishu.cn/callback/ws/endpoint".into());
    assert!(cfg.validate_channels().is_err());
    cfg.channels.feishu.ws_endpoint_url = None;
    cfg.channels.feishu.allow_custom_endpoints = false;
    assert!(cfg.validate_channels().is_ok());

    cfg.channels.feishu.ws_ack_timeout_ms = 3_001;
    assert!(cfg.validate_channels().is_err());
    cfg.channels.feishu.ws_ack_timeout_ms = 2_500;
    cfg.channels.feishu.ws_max_frame_bytes = 8 * 1024 * 1024;
    cfg.channels.feishu.ws_max_message_bytes = 4 * 1024 * 1024;
    assert!(cfg.validate_channels().is_err());
    cfg.channels.feishu.ws_max_message_bytes = 8 * 1024 * 1024;
    cfg.channels.feishu.ws_reconnect_max_ms = 100;
    assert!(cfg.validate_channels().is_err());
}

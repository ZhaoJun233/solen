//! Deterministic headless `OpenAPI` 3.1 export and contract calibration checks.
use serde_json::Value;
use solen_control::openapi::document;

fn pointer<'a>(doc: &'a Value, path: &str) -> &'a Value {
    doc.pointer(path).expect("documented pointer")
}

fn escape(path: &str) -> String {
    path.replace('~', "~0").replace('/', "~1")
}

fn response_schema<'a>(doc: &'a Value, path: &str, method: &str, status: &str) -> &'a Value {
    let raw = format!(
        "/paths/{}/{method}/responses/{status}/content/application~1json/schema",
        escape(path)
    );
    doc.pointer(&raw).expect("response schema")
}

fn request_schema<'a>(doc: &'a Value, path: &str, method: &str) -> &'a Value {
    let raw = format!(
        "/paths/{}/{method}/requestBody/content/application~1json/schema",
        escape(path)
    );
    doc.pointer(&raw).expect("request schema")
}

fn parameter_schema<'a>(doc: &'a Value, path: &str, method: &str, index: &str) -> &'a Value {
    let raw = format!("/paths/{}/{method}/parameters/{index}/schema", escape(path));
    doc.pointer(&raw).expect("parameter schema")
}

fn assert_required_contains(schema: &Value, expected: &[&str]) {
    let required = schema
        .get("required")
        .and_then(Value::as_array)
        .expect("required array");
    for field in expected {
        assert!(
            required.iter().any(|value| value.as_str() == Some(field)),
            "missing required field {field:?} in {schema:?}"
        );
    }
}

#[test]
fn exports_deterministic_headless_document_and_writes_requested_snapshot() {
    let first = document();
    let second = document();
    let first_bytes = serde_json::to_vec(&first).expect("serialize first");
    let second_bytes = serde_json::to_vec(&second).expect("serialize second");
    assert_eq!(
        first_bytes, second_bytes,
        "OpenAPI export must be byte identical"
    );
    let pretty = serde_json::to_string_pretty(&first).expect("pretty");
    assert_eq!(
        pretty,
        serde_json::to_string_pretty(&second).expect("pretty second")
    );
    if let Ok(path) = std::env::var("SOLEN_OPENAPI_SNAPSHOT") {
        std::fs::write(&path, format!("{pretty}\n")).expect("write OpenAPI snapshot");
    }
}

#[test]
fn health_and_ready_schemas_are_split_with_required_fields() {
    let doc = document();
    assert_eq!(pointer(&doc, "/openapi"), &Value::from("3.1.0"));
    assert_eq!(
        pointer(&doc, "/info/version"),
        &Value::from(env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(
        pointer(&doc, "/paths").as_object().expect("paths").len(),
        13
    );

    let health = response_schema(&doc, "/healthz", "get", "200");
    assert_required_contains(health, &["status", "service", "version", "timestamp_unix"]);
    assert!(pointer(health, "/properties").get("components").is_none());
    assert_eq!(
        pointer(health, "/properties/status/const"),
        &Value::from("ok")
    );
    assert!(
        pointer(&doc, "/paths/~1healthz/get/responses")
            .get("503")
            .is_none()
    );

    let ready = response_schema(&doc, "/readyz", "get", "200");
    assert_required_contains(
        ready,
        &[
            "status",
            "service",
            "version",
            "timestamp_unix",
            "components",
        ],
    );
    assert_eq!(
        pointer(ready, "/properties/status/enum"),
        &serde_json::json!(["ready", "not_ready"])
    );
    let ready_503 = response_schema(&doc, "/readyz", "get", "503");
    assert_eq!(
        pointer(ready_503, "/properties/status/enum"),
        &serde_json::json!(["ready", "not_ready"])
    );
    assert_required_contains(ready_503, &["components"]);
}

#[test]
fn status_schema_declares_required_fields_and_tight_enums() {
    let doc = document();
    let status = response_schema(&doc, "/api/v1/status", "get", "200");
    assert_required_contains(
        status,
        &[
            "service",
            "version",
            "timestamp_unix",
            "ready",
            "components",
            "runtime",
            "channels",
            "providers",
        ],
    );
    assert_required_contains(
        pointer(status, "/properties/runtime"),
        &[
            "active_actors",
            "channel_count",
            "provider_count",
            "tool_count",
            "reminders_compiled",
            "reminders_enabled",
            "backpressure",
            "rss_kib",
            "token_budget",
        ],
    );
    let backpressure = pointer(status, "/properties/runtime/properties/backpressure");
    assert_required_contains(backpressure, &["dropped_turns", "mailbox_full"]);

    let provider = pointer(status, "/properties/providers/items");
    assert_required_contains(
        provider,
        &[
            "id",
            "kind",
            "default_model",
            "priority",
            "supports_vision",
            "circuit_state",
        ],
    );
    assert_eq!(
        pointer(provider, "/properties/circuit_state/enum"),
        &serde_json::json!(["closed", "open", "half_open", "unknown"])
    );
    assert_eq!(
        pointer(provider, "/properties/kind/enum"),
        &serde_json::json!(["openai_compatible", "anthropic", "gemini"])
    );
    let channel = pointer(status, "/properties/channels/items");
    assert_required_contains(channel, &["kind", "label"]);
    assert_eq!(
        pointer(channel, "/properties/kind/enum"),
        &serde_json::json!(["qq_private", "qq_official", "feishu", "local"])
    );
}

#[test]
fn status_schema_declares_nullable_rss_and_token_budget_contract() {
    let doc = document();
    let status = response_schema(&doc, "/api/v1/status", "get", "200");
    let rss_kib = pointer(status, "/properties/runtime/properties/rss_kib");
    assert_eq!(
        pointer(rss_kib, "/type"),
        &serde_json::json!(["integer", "null"])
    );
    assert_eq!(pointer(rss_kib, "/minimum"), &Value::from(0));
    let token_budget = pointer(status, "/properties/runtime/properties/token_budget");
    assert_eq!(
        pointer(token_budget, "/type"),
        &serde_json::json!(["object", "null"])
    );
    assert_required_contains(
        token_budget,
        &[
            "window_utc_day",
            "daily_limit",
            "used_tokens",
            "reserved_tokens",
            "settled_tokens",
            "unresolved_tokens",
            "remaining_tokens",
            "active_reserved_attempts",
            "unresolved_attempts",
            "per_turn_max_tokens",
            "max_output_tokens_per_call",
        ],
    );
    assert_eq!(
        pointer(token_budget, "/properties/window_utc_day/pattern"),
        &Value::from("^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
    );
    assert_eq!(
        pointer(token_budget, "/properties/per_turn_max_tokens/type"),
        &serde_json::json!(["integer", "null"])
    );
    assert_eq!(
        pointer(token_budget, "/properties/max_output_tokens_per_call/type"),
        &serde_json::json!(["integer", "null"])
    );
    assert_eq!(
        pointer(
            token_budget,
            "/properties/max_output_tokens_per_call/maximum"
        ),
        &Value::from(4_294_967_295_u64)
    );
}

#[test]
fn conversation_schemas_declare_required_nullable_and_optional_pacing() {
    let doc = document();
    let page = response_schema(&doc, "/api/v1/conversations", "get", "200");
    assert_required_contains(page, &["items", "next_cursor"]);
    let cursor = pointer(page, "/properties/next_cursor");
    assert_eq!(
        pointer(cursor, "/type"),
        &serde_json::json!(["object", "null"])
    );
    assert_required_contains(
        cursor,
        &["cursor_last_active_unix", "cursor_conversation_key"],
    );

    let record = pointer(page, "/properties/items/items");
    assert_required_contains(
        record,
        &[
            "conversation_key",
            "channel_kind",
            "title_masked",
            "persona_id",
            "model_override",
            "muted",
            "last_active_unix",
        ],
    );
    assert!(
        pointer(record, "/required")
            .as_array()
            .is_some_and(|required| !required
                .iter()
                .any(|value| value.as_str() == Some("pacing_json"))),
        "pacing_json is omitted from the wire record when unset"
    );
    assert_eq!(
        pointer(record, "/properties/pacing_json/type"),
        &Value::from("string")
    );
    assert_eq!(
        pointer(record, "/properties/persona_id/type"),
        &serde_json::json!(["string", "null"])
    );
    assert_eq!(
        pointer(record, "/properties/model_override/type"),
        &serde_json::json!(["string", "null"])
    );
    assert_eq!(
        pointer(record, "/properties/channel_kind/enum"),
        &serde_json::json!(["qq_private", "qq_official", "feishu", "local"])
    );

    let detail = response_schema(&doc, "/api/v1/conversations/{key}", "get", "200");
    assert!(
        detail.get("allOf").is_some(),
        "detail schema must be an allOf composition"
    );
    let summary = pointer(detail, "/allOf/1/properties/summary");
    assert_required_contains(
        summary,
        &["present", "covered_until_msg_id", "updated_unix", "chars"],
    );
    assert_eq!(
        pointer(summary, "/properties/covered_until_msg_id/type"),
        &serde_json::json!(["integer", "null"])
    );
    assert_eq!(
        pointer(summary, "/properties/updated_unix/type"),
        &serde_json::json!(["integer", "null"])
    );
    let patch = response_schema(&doc, "/api/v1/conversations/{key}", "patch", "200");
    assert_required_contains(patch, &["conversation_key", "muted"]);
}

#[test]
fn rule_fact_reminder_secret_and_reload_schemas_are_calibrated() {
    let doc = document();
    let rules = response_schema(&doc, "/api/v1/access-rules", "get", "200");
    let rule = pointer(rules, "/properties/items/items");
    assert_required_contains(
        rule,
        &[
            "scope_key",
            "principal_id",
            "role",
            "direct_allowlisted",
            "allowed_tools",
            "updated_unix",
        ],
    );
    assert_eq!(
        pointer(rule, "/properties/role/enum"),
        &serde_json::json!(["owner", "admin", "member", "blocked"])
    );

    let facts = response_schema(&doc, "/api/v1/memory/facts", "get", "200");
    let fact = pointer(facts, "/properties/items/items");
    assert_required_contains(
        fact,
        &[
            "id",
            "scope_key",
            "subject_id",
            "category",
            "content",
            "updated_unix",
        ],
    );
    assert_eq!(
        pointer(fact, "/properties/subject_id/type"),
        &serde_json::json!(["string", "null"])
    );

    let put_secret = response_schema(&doc, "/api/v1/secrets/{name}", "put", "200");
    assert_required_contains(
        put_secret,
        &["name", "stored", "updated_unix", "restart_required"],
    );

    let reload = response_schema(&doc, "/api/v1/tools/reload-mcp", "post", "200");
    assert_required_contains(
        reload,
        &[
            "reloaded",
            "provider_count",
            "tool_count",
            "mcp_servers_active",
            "retired_mcp_providers",
        ],
    );
    assert_eq!(
        pointer(
            &doc,
            "/paths/~1api~1v1~1tools~1reload-mcp/post/responses/429/headers/Retry-After/schema/type"
        ),
        &Value::from("integer")
    );
    let error = pointer(
        &doc,
        "/components/responses/ControlError/content/application~1json/schema",
    );
    assert_required_contains(error, &["error"]);
    assert_eq!(
        pointer(error, "/properties/error/properties/kind/enum"),
        &serde_json::json!([
            "permanent",
            "transient",
            "cancelled",
            "policy_denied",
            "internal"
        ])
    );
}

#[test]
fn reminder_schema_is_minimal_metadata_without_raw_payload_or_creator() {
    let doc = document();
    let reminders = response_schema(&doc, "/api/v1/reminders", "get", "200");
    assert_required_contains(reminders, &["conversation_key_masked", "items"]);
    assert_eq!(
        pointer(reminders, "/properties/conversation_key_masked/type"),
        &Value::from("string")
    );
    let reminder = pointer(reminders, "/properties/items/items");
    assert_required_contains(
        reminder,
        &[
            "id",
            "conversation_key_masked",
            "schedule_kind",
            "cron_expr",
            "next_run_at",
            "enabled",
            "last_run_at",
            "created_at",
            "updated_at",
        ],
    );
    let reminder_properties = pointer(reminder, "/properties")
        .as_object()
        .expect("reminder properties");
    assert_eq!(reminder_properties.len(), 9);
    assert!(reminder_properties.get("payload_text").is_none());
    assert!(reminder_properties.get("created_by").is_none());
    assert_eq!(
        pointer(reminder, "/properties/schedule_kind/enum"),
        &serde_json::json!(["once", "cron"])
    );
    assert_eq!(
        pointer(reminder, "/properties/cron_expr/type"),
        &serde_json::json!(["string", "null"])
    );
    assert_eq!(
        pointer(reminder, "/properties/last_run_at/type"),
        &serde_json::json!(["integer", "null"])
    );
    for status in ["403", "501"] {
        assert!(
            doc.pointer(&format!(
                "/paths/~1api~1v1~1reminders/get/responses/{status}"
            ))
            .is_some(),
            "reminders must document {status}"
        );
    }
    let serialized = doc.to_string();
    for forbidden in ["payload_text", "created_by"] {
        assert!(
            !serialized.contains(forbidden),
            "OpenAPI document must never expose {forbidden}"
        );
    }
}

#[test]
fn request_schemas_annotate_patch_and_rule_constraints() {
    let doc = document();
    let patch = request_schema(&doc, "/api/v1/conversations/{key}", "patch");
    assert_eq!(pointer(patch, "/minProperties"), &Value::from(1));
    assert_eq!(pointer(patch, "/additionalProperties"), &Value::from(false));
    assert_eq!(
        pointer(patch, "/properties/persona_id/type"),
        &serde_json::json!(["string", "null"])
    );
    assert_eq!(
        pointer(patch, "/properties/persona_id/x-unicode-max-scalars"),
        &Value::from(128)
    );
    let pacing = pointer(patch, "/properties/pacing");
    assert_eq!(
        pointer(pacing, "/type"),
        &serde_json::json!(["object", "null"])
    );
    assert_eq!(
        pointer(pacing, "/additionalProperties"),
        &Value::from(false)
    );
    for field in [
        "debounce_ms",
        "debounce_max_messages",
        "interjection_enabled",
        "interjection_probability",
        "interjection_cooldown_secs",
    ] {
        assert!(
            pointer(pacing, "/properties").get(field).is_some(),
            "missing pacing field {field}"
        );
    }

    let rule = request_schema(&doc, "/api/v1/access-rules", "put");
    assert_eq!(
        pointer(rule, "/properties/scope_key/x-utf8-max-bytes"),
        &Value::from(256)
    );
    assert_eq!(
        pointer(rule, "/properties/principal_id/x-unicode-max-scalars"),
        &Value::from(128)
    );
    assert_eq!(
        pointer(rule, "/properties/role/enum"),
        &serde_json::json!(["owner", "admin", "member", "blocked"])
    );
    assert_eq!(
        pointer(rule, "/properties/allowed_tools/items/maxLength"),
        &Value::from(64)
    );
}

#[test]
fn request_schemas_annotate_secret_and_query_parameters() {
    let doc = document();
    let secret = request_schema(&doc, "/api/v1/secrets/{name}", "put");
    assert_eq!(
        pointer(secret, "/properties/value/x-utf8-max-bytes"),
        &Value::from(8192)
    );
    assert_eq!(
        pointer(secret, "/properties/value/writeOnly"),
        &Value::from(true)
    );
    let name_param = parameter_schema(&doc, "/api/v1/secrets/{name}", "put", "0");
    assert_eq!(pointer(name_param, "/x-utf8-max-bytes"), &Value::from(128));
    assert_eq!(
        parameter_schema(&doc, "/api/v1/conversations", "get", "3"),
        &serde_json::json!({"enum":["qq_private","qq_official","feishu","local"]})
    );
    assert_eq!(
        parameter_schema(&doc, "/api/v1/conversations", "get", "5"),
        &serde_json::json!({"enum":["private","official"]})
    );
    assert_eq!(
        pointer(
            parameter_schema(&doc, "/api/v1/conversations", "get", "0"),
            "/default"
        ),
        &Value::from(50)
    );
    assert_eq!(
        pointer(
            parameter_schema(&doc, "/api/v1/memory/facts", "get", "2"),
            "/default"
        ),
        &Value::from(20)
    );
}

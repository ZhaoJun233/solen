use super::Operation;
use serde_json::{Map, Value, json};

fn object_with_required(properties: Value, required: &[&str]) -> Value {
    Value::Object(Map::from_iter([
        ("type".into(), json!("object")),
        ("properties".into(), properties),
        ("required".into(), json!(required)),
    ]))
}
fn object(properties: Value) -> Value {
    let required = properties
        .as_object()
        .map(|map| map.keys().cloned().collect::<Vec<_>>())
        .unwrap_or_default();
    Value::Object(Map::from_iter([
        ("type".into(), json!("object")),
        ("properties".into(), properties),
        ("required".into(), json!(required)),
    ]))
}
fn array(items: Value) -> Value {
    Value::Object(Map::from_iter([
        ("type".into(), json!("array")),
        ("items".into(), items),
    ]))
}
fn int64() -> Value {
    json!({"type":"integer","format":"int64"})
}
fn nullable_int64() -> Value {
    json!({"type":["integer","null"],"format":"int64"})
}
fn uint64() -> Value {
    json!({"type":"integer","minimum":0})
}
fn nullable_uint64() -> Value {
    json!({"type":["integer","null"],"minimum":0})
}
fn nullable_string() -> Value {
    json!({"type":["string","null"]})
}
fn channel_kind() -> Value {
    json!({"enum":["qq_private","qq_official","feishu","local"]})
}
fn role() -> Value {
    json!({"enum":["owner","admin","member","blocked"]})
}
fn conversation() -> Value {
    object_with_required(
        json!({
            "conversation_key":{"type":"string"},
            "channel_kind":channel_kind(),
            "title_masked":{"type":"string"},
            "persona_id":nullable_string(),
            "model_override":nullable_string(),
            "pacing_json":{"type":"string","description":"Optional serialized ConversationPacingOverride JSON string; omitted when unset."},
            "muted":{"type":"boolean"},
            "last_active_unix":int64()
        }),
        &[
            "conversation_key",
            "channel_kind",
            "title_masked",
            "persona_id",
            "model_override",
            "muted",
            "last_active_unix",
        ],
    )
}
fn health() -> Value {
    object(json!({
        "status":{"const":"ok"},
        "service":{"type":"string"},
        "version":{"type":"string"},
        "timestamp_unix":int64()
    }))
}
fn ready() -> Value {
    object(json!({
        "status":{"enum":["ready","not_ready"]},
        "service":{"type":"string"},
        "version":{"type":"string"},
        "timestamp_unix":int64(),
        "components":{"type":"object","additionalProperties":{"type":"boolean"}}
    }))
}
fn token_budget() -> Value {
    let counter = uint64();
    json!({
        "type":["object","null"],
        "description":"Active UTC daily token budget window; null when budgeting is disabled.",
        "required":[
            "window_utc_day","daily_limit","used_tokens","reserved_tokens","settled_tokens",
            "unresolved_tokens","remaining_tokens","active_reserved_attempts",
            "unresolved_attempts","per_turn_max_tokens","max_output_tokens_per_call"
        ],
        "properties":{
            "window_utc_day":{"type":"string","pattern":"^[0-9]{4}-[0-9]{2}-[0-9]{2}$","description":"UTC calendar day (YYYY-MM-DD) described by this snapshot."},
            "daily_limit":counter,"used_tokens":counter,"reserved_tokens":counter,
            "settled_tokens":counter,"unresolved_tokens":counter,"remaining_tokens":counter,
            "active_reserved_attempts":counter,"unresolved_attempts":counter,
            "per_turn_max_tokens":nullable_uint64(),
            "max_output_tokens_per_call":{"type":["integer","null"],"minimum":0,"maximum":4_294_967_295_u64}
        }
    })
}
fn status() -> Value {
    let counter = json!({"type":"integer","minimum":0});
    let components = json!({"type":"object","additionalProperties":{"type":"boolean"}});
    let runtime = object(json!({
        "active_actors":counter,"channel_count":counter,"provider_count":counter,"tool_count":counter,
        "reminders_compiled":{"type":"boolean"},"reminders_enabled":{"type":"boolean"},
        "backpressure":object(json!({"dropped_turns":counter,"mailbox_full":counter})),
        "rss_kib":{"type":["integer","null"],"minimum":0,"description":"Resident set size in KiB from Linux /proc/self/status VmRSS; null when unavailable."},
        "token_budget":token_budget()
    }));
    let provider = object(json!({
        "id":{"type":"string"},"kind":{"enum":["openai_compatible","anthropic","gemini"]},
        "default_model":{"type":"string"},
        "priority":{"type":"integer","minimum":0},"supports_vision":{"type":"boolean"},
        "circuit_state":{"enum":["closed","open","half_open","unknown"]}
    }));
    object(json!({
        "service":{"const":"solend"},"version":{"type":"string"},"timestamp_unix":int64(),
        "ready":{"type":"boolean"},"components":components,"runtime":runtime,
        "channels":array(object(json!({"kind":channel_kind(),"label":{"type":"string"}}))),
        "providers":array(provider)
    }))
}
fn success(op: Operation) -> Value {
    let string = json!({"type":"string"});
    let integer = json!({"type":"integer"});
    let flag = json!({"type":"boolean"});
    match op {
        Operation::Health => health(),
        Operation::Ready => ready(),
        Operation::Document => object(json!({
            "openapi":{"const":"3.1.0"},
            "info":{"type":"object"},
            "paths":{"type":"object"},
            "components":{"type":"object"}
        })),
        Operation::Status => status(),
        Operation::Conversations => object(json!({
            "items":array(conversation()),
            "next_cursor":{
                "type":["object","null"],
                "required":["cursor_last_active_unix","cursor_conversation_key"],
                "properties":{"cursor_last_active_unix":int64(),"cursor_conversation_key":string}
            }
        })),
        Operation::Conversation => {
            json!({"allOf":[conversation(),object(json!({"summary":object(json!({
                "present":flag,"covered_until_msg_id":nullable_int64(),
                "updated_unix":nullable_int64(),"chars":integer
            }))}))]})
        }
        Operation::Patch => conversation(),
        Operation::Clear => object(json!({"conversation_key":string,"cleared":flag})),
        Operation::Facts => object(json!({"items":array(object(json!({
            "id":int64(),"scope_key":string,"subject_id":nullable_string(),
            "category":string,"content":string,"updated_unix":int64()
        })))})),
        Operation::Rules => object(json!({"items":array(object(json!({
            "scope_key":string,"principal_id":string,"role":role(),
            "direct_allowlisted":flag,"allowed_tools":array(string.clone()),"updated_unix":int64()
        })))})),
        Operation::PutRule => object(json!({"stored":flag})),
        Operation::DeleteRule => object(json!({"deleted":flag})),
        Operation::Secrets => object(json!({"names":array(string)})),
        Operation::PutSecret => object(json!({
            "name":string,"stored":flag,"updated_unix":int64(),"restart_required":flag
        })),
        Operation::DeleteSecret => object(json!({"name":string,"deleted":flag})),
        Operation::Reload => object(json!({
            "reloaded":flag,"provider_count":integer,"tool_count":integer,
            "mcp_servers_active":integer,"retired_mcp_providers":integer
        })),
        Operation::Reminders => object(json!({
            "conversation_key_masked":string,
            "items":array(object(json!({
                "id":string,"conversation_key_masked":string,
                "schedule_kind":{"enum":["once","cron"]},
                "cron_expr":nullable_string(),"next_run_at":int64(),
                "last_run_at":nullable_int64(),"enabled":flag,"created_at":int64(),"updated_at":int64()
            })))
        })),
        Operation::Cancel => object(json!({"id":string,"cancelled":flag})),
    }
}
fn response(description: &str, schema: &Value) -> Value {
    json!({"description":description,"content":{"application/json":{"schema":schema}}})
}
pub(super) fn describe(route: &super::Route) -> Value {
    let mut out = Map::new();
    out.insert("200".into(), response("Success", &success(route.operation)));
    if route.operation == Operation::Ready {
        out.insert(
            "503".into(),
            response("Not ready", &success(route.operation)),
        );
    }
    if !route.public() {
        for code in ["400", "401", "403", "413", "500", "503", "default"] {
            out.insert(
                code.into(),
                json!({"$ref":"#/components/responses/ControlError"}),
            );
        }
        let forbidden = match route.operation {
            Operation::PutRule => Some(
                "official_domain_forbidden: official: requires member or blocked, no direct allowlist, and registered read-only tools",
            ),
            Operation::Facts => Some("official_memory_read_forbidden: no official: fact access"),
            Operation::Reminders | Operation::Cancel => Some(
                "official_reminder_forbidden: no official: reminders; disabled feature returns 501 first",
            ),
            Operation::Health
            | Operation::Ready
            | Operation::Document
            | Operation::Status
            | Operation::Conversations
            | Operation::Conversation
            | Operation::Patch
            | Operation::Clear
            | Operation::Rules
            | Operation::DeleteRule
            | Operation::Secrets
            | Operation::PutSecret
            | Operation::DeleteSecret
            | Operation::Reload => None,
        };
        if let Some(description) = forbidden {
            out.insert(
                "403".into(),
                json!({"$ref":"#/components/responses/ControlError","description":description}),
            );
        }
        if route.body_limit > 0 {
            out.insert(
                "415".into(),
                json!({"$ref":"#/components/responses/ControlError"}),
            );
        }
        if matches!(
            route.operation,
            Operation::Conversation
                | Operation::Patch
                | Operation::Clear
                | Operation::DeleteRule
                | Operation::DeleteSecret
                | Operation::Cancel
        ) {
            out.insert(
                "404".into(),
                json!({"$ref":"#/components/responses/ControlError"}),
            );
        }
        if matches!(route.operation, Operation::Reminders | Operation::Cancel) {
            out.insert(
                "501".into(),
                json!({"$ref":"#/components/responses/ControlError"}),
            );
        }
        if route.operation == Operation::Reload {
            out.insert(
                "409".into(),
                json!({"$ref":"#/components/responses/ControlError"}),
            );
            out.insert(
                "429".into(),
                json!({
                    "$ref":"#/components/responses/ControlError",
                    "headers":{"Retry-After":{
                        "description":"Whole seconds to wait before retrying.",
                        "schema":{"type":"integer","minimum":1}
                    }}
                }),
            );
        }
    }
    Value::Object(out)
}
pub(super) fn error() -> Value {
    response(
        "Request failed",
        &json!({"type":"object","required":["error"],"properties":{
            "error":{"type":"object","required":["code","kind","message"],"properties":{
                "code":{"type":"string"},"message":{"type":"string"},
                "kind":{"enum":["permanent","transient","cancelled","policy_denied","internal"]}
            }}
        }}),
    )
}

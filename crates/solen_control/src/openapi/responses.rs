use super::Operation;
use serde_json::{Map, Value, json};

fn object(properties: Value) -> Value {
    Value::Object(Map::from_iter([
        ("type".into(), json!("object")),
        ("properties".into(), properties),
    ]))
}
fn array(items: Value) -> Value {
    Value::Object(Map::from_iter([
        ("type".into(), json!("array")),
        ("items".into(), items),
    ]))
}
fn conversation() -> Value {
    object(json!({
        "conversation_key":{"type":"string"},"channel_kind":{"type":"string"},
        "title_masked":{"type":"string"},"persona_id":{"type":["string","null"]},
        "model_override":{"type":["string","null"]},"pacing_json":{"type":"string"},
        "muted":{"type":"boolean"},"last_active_unix":{"type":"integer","format":"int64"}
    }))
}
fn status() -> Value {
    let counter = json!({"type":"integer","minimum":0});
    let components = json!({"type":"object","additionalProperties":{"type":"boolean"}});
    let runtime = object(json!({
        "active_actors":counter,"channel_count":counter,"provider_count":counter,"tool_count":counter,
        "reminders_compiled":{"type":"boolean"},"reminders_enabled":{"type":"boolean"},
        "backpressure":object(json!({"dropped_turns":counter,"mailbox_full":counter}))
    }));
    let provider = object(json!({
        "id":{"type":"string"},"kind":{"type":"string"},"default_model":{"type":"string"},
        "priority":counter,"supports_vision":{"type":"boolean"},
        "circuit_state":{"enum":["closed","open","half_open","unknown"]}
    }));
    object(json!({
        "service":{"const":"solend"},"version":{"type":"string"},"timestamp_unix":{"type":"integer"},
        "ready":{"type":"boolean"},"components":components,"runtime":runtime,
        "channels":array(object(json!({"kind":{"type":"string"},"label":{"type":"string"}}))),
        "providers":array(provider)
    }))
}
fn success(op: Operation) -> Value {
    let string = json!({"type":"string"});
    let integer = json!({"type":"integer"});
    let flag = json!({"type":"boolean"});
    match op {
        Operation::Health | Operation::Ready => object(
            json!({"status":string,"service":string,"version":string,"timestamp_unix":integer,"components":{"type":"object","additionalProperties":flag}}),
        ),
        Operation::Document => {
            object(json!({"openapi":{"const":"3.1.0"},"paths":{"type":"object"}}))
        }
        Operation::Status => status(),
        Operation::Conversations => object(json!({
            "items":array(conversation()),"next_cursor":{"type":["object","null"],
                "required":["cursor_last_active_unix","cursor_conversation_key"],
                "properties":{"cursor_last_active_unix":integer,"cursor_conversation_key":string}}
        })),
        Operation::Conversation => {
            json!({"allOf":[conversation(),object(json!({"summary":object(json!({
                "present":flag,"covered_until_msg_id":{"type":["integer","null"]},
                "updated_unix":{"type":["integer","null"]},"chars":integer
            }))}))]})
        }
        Operation::Patch => conversation(),
        Operation::Clear => object(json!({"conversation_key":string,"cleared":flag})),
        Operation::Facts => object(json!({"items":array(object(json!({
            "id":integer,"scope_key":string,"subject_id":{"type":["string","null"]},
            "category":string,"content":string,"updated_unix":integer
        })))})),
        Operation::Rules => object(json!({"items":array(object(json!({
            "scope_key":string,"principal_id":string,"role":string,
            "direct_allowlisted":flag,"allowed_tools":array(string.clone()),"updated_unix":integer
        })))})),
        Operation::PutRule => object(json!({"stored":flag})),
        Operation::DeleteRule => object(json!({"deleted":flag})),
        Operation::Secrets => object(json!({"names":array(string)})),
        Operation::PutSecret => object(
            json!({"name":string,"stored":flag,"updated_unix":integer,"restart_required":flag}),
        ),
        Operation::DeleteSecret => object(json!({"name":string,"deleted":flag})),
        Operation::Reload => object(json!({
            "reloaded":flag,"provider_count":integer,"tool_count":integer,
            "mcp_servers_active":integer,"retired_mcp_providers":integer
        })),
        Operation::Reminders => object(
            json!({"conversation_key":string,"items":array(object(json!({
                "id":string,"conversation_key":string,"created_by":string,"schedule_kind":string,
                "cron_expr":{"type":["string","null"]},"next_run_at":integer,"payload_text":string,
                "enabled":flag,"last_run_at":{"type":["integer","null"]},"created_at":integer,"updated_at":integer
            })))}),
        ),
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
            for code in ["409", "429"] {
                out.insert(
                    code.into(),
                    json!({"$ref":"#/components/responses/ControlError"}),
                );
            }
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

//! The same operation table drives Axum registration and `OpenAPI` generation.
mod responses;
use axum::http::Method;
use serde_json::{Map, Value, json};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Operation {
    Health,
    Ready,
    Document,
    Status,
    Conversations,
    Conversation,
    Patch,
    Clear,
    Facts,
    Rules,
    PutRule,
    DeleteRule,
    Secrets,
    PutSecret,
    DeleteSecret,
    Reload,
    Reminders,
    Cancel,
}

/// One mounted and documented HTTP operation.
#[derive(Clone)]
pub struct Route {
    /// Canonical route template.
    pub path: &'static str,
    /// HTTP method accepted by this operation.
    pub method: Method,
    /// Route-specific request limit before the global cap.
    pub body_limit: usize,
    pub(crate) operation: Operation,
}
impl Route {
    const fn new(
        method: Method,
        path: &'static str,
        operation: Operation,
        body_limit: usize,
    ) -> Self {
        Self {
            path,
            method,
            body_limit,
            operation,
        }
    }
    pub(crate) const fn public(&self) -> bool {
        matches!(self.operation, Operation::Health | Operation::Ready)
    }
}
const RULES: &str = "/api/v1/access-rules";
const CONVERSATION: &str = "/api/v1/conversations/{key}";
const SECRET: &str = "/api/v1/secrets/{name}";
const REMINDERS: &str = "/api/v1/reminders";
/// JSON endpoints only. Excludes metrics, asset guards, and WebSocket upgrades.
pub static ROUTE_MANIFEST: &[Route] = &[
    Route::new(Method::GET, "/healthz", Operation::Health, 0),
    Route::new(Method::GET, "/readyz", Operation::Ready, 0),
    Route::new(Method::GET, "/api/v1/openapi.json", Operation::Document, 0),
    Route::new(Method::GET, "/api/v1/status", Operation::Status, 0),
    Route::new(
        Method::GET,
        "/api/v1/conversations",
        Operation::Conversations,
        0,
    ),
    Route::new(Method::GET, CONVERSATION, Operation::Conversation, 0),
    Route::new(Method::PATCH, CONVERSATION, Operation::Patch, 65536),
    Route::new(
        Method::POST,
        "/api/v1/conversations/{key}/clear-context",
        Operation::Clear,
        4096,
    ),
    Route::new(Method::GET, "/api/v1/memory/facts", Operation::Facts, 0),
    Route::new(Method::GET, RULES, Operation::Rules, 0),
    Route::new(Method::PUT, RULES, Operation::PutRule, 65536),
    Route::new(Method::DELETE, RULES, Operation::DeleteRule, 0),
    Route::new(Method::GET, "/api/v1/secrets", Operation::Secrets, 0),
    Route::new(Method::PUT, SECRET, Operation::PutSecret, 16384),
    Route::new(Method::DELETE, SECRET, Operation::DeleteSecret, 0),
    Route::new(
        Method::POST,
        "/api/v1/tools/reload-mcp",
        Operation::Reload,
        4096,
    ),
    Route::new(Method::GET, REMINDERS, Operation::Reminders, 0),
    Route::new(Method::DELETE, REMINDERS, Operation::Cancel, 0),
];

fn parameters(op: Operation) -> Vec<Value> {
    let names: &[&str] = match op {
        Operation::Conversation | Operation::Patch | Operation::Clear => &["key"],
        Operation::PutSecret | Operation::DeleteSecret => &["name"],
        Operation::Conversations => &[
            "limit",
            "cursor_last_active_unix",
            "cursor_conversation_key",
            "channel",
            "muted",
            "domain",
        ],
        Operation::Facts => &["scope_key", "q", "limit"],
        Operation::Rules => &["scope_key"],
        Operation::DeleteRule => &["scope_key", "principal_id"],
        Operation::Reminders => &["conversation_key"],
        Operation::Cancel => &["conversation_key", "id"],
        Operation::Health
        | Operation::Ready
        | Operation::Document
        | Operation::Status
        | Operation::PutRule
        | Operation::Secrets
        | Operation::Reload => &[],
    };
    names.iter().map(|&name| parameter(op, name)).collect()
}
fn parameter(op: Operation, name: &str) -> Value {
    let location = if matches!(name, "key" | "name") {
        "path"
    } else {
        "query"
    };
    let required = location == "path"
        || matches!(
            op,
            Operation::DeleteRule | Operation::Reminders | Operation::Cancel
        )
        || (op == Operation::Facts && name == "scope_key");
    let schema = match name {
        "limit" => {
            json!({"type":"integer","minimum":1,"maximum":100,"default":if op==Operation::Facts{20}else{50}})
        }
        "cursor_last_active_unix" => json!({"type":"integer","format":"int64"}),
        "muted" => json!({"type":"boolean"}),
        "channel" => json!({"enum":["qq_private","qq_official","feishu","local"]}),
        "domain" => json!({"enum":["private","official"]}),
        "key" => json!({"type":"string","minLength":1,"maxLength":256,"x-utf8-max-bytes":256}),
        "name" => json!({"type":"string","minLength":1,"maxLength":128,"x-utf8-max-bytes":128}),
        "scope_key" | "conversation_key" => {
            json!({"type":"string","minLength":1,"maxLength":256,"x-utf8-max-bytes":256})
        }
        "principal_id" | "id" => {
            json!({"type":"string","minLength":1,"maxLength":128,"x-unicode-max-scalars":128})
        }
        "q" => json!({"type":"string","maxLength":256,"x-utf8-max-bytes":256}),
        _ => json!({"type":"string"}),
    };
    json!({"name":name,"in":location,"required":required,"schema":schema})
}
fn request_schema(op: Operation) -> Value {
    let (properties, required) = match op {
        Operation::Patch => {
            return json!({"type":"object","minProperties":1,"additionalProperties":false,"properties":{
                "muted":{"type":["boolean","null"],"description":"true mutes; null clears back to false."},
                "persona_id":{"type":["string","null"],"maxLength":128,"x-unicode-max-scalars":128,"description":"Up to 128 Unicode scalars without control characters; null clears."},
                "model_override":{"type":["string","null"],"maxLength":128,"x-unicode-max-scalars":128,"description":"Up to 128 Unicode scalars without control characters; null clears."},
                "pacing":{"type":["object","null"],"additionalProperties":false,"description":"Whole-object replacement (not a sub-field merge); null resets pacing.","properties":{
                    "debounce_ms":{"type":"integer","minimum":0,"maximum":5000},"debounce_max_messages":{"type":"integer","minimum":1,"maximum":32},"interjection_enabled":{"type":"boolean"},"interjection_probability":{"type":"integer","minimum":0,"maximum":20},"interjection_cooldown_secs":{"type":"integer","minimum":30}}}
            }});
        }
        Operation::PutRule => (
            json!({
                "scope_key":{"type":"string","minLength":1,"maxLength":256,"x-utf8-max-bytes":256,"description":"Valid conversation key or '*' for the global default."},
                "principal_id":{"type":"string","minLength":1,"maxLength":128,"x-unicode-max-scalars":128,"description":"1..128 Unicode scalars without whitespace or control characters; '*' is distinct from a concrete principal."},
                "role":{"enum":["owner","admin","member","blocked"],"description":"For official: scopes (case-insensitive), only member or blocked is allowed and direct_allowlisted must be false."},
                "direct_allowlisted":{"type":"boolean"},
                "allowed_tools":{"type":"array","description":"For official: scopes every tool must be registered and read-only; global '*' scopes cannot be direct-allowlisted.","maxItems":64,"items":{"type":"string","minLength":1,"maxLength":64,"pattern":"^[A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?$"}}
            }),
            json!([
                "scope_key",
                "principal_id",
                "role",
                "direct_allowlisted",
                "allowed_tools"
            ]),
        ),
        Operation::PutSecret => (
            json!({"value":{"type":"string","minLength":1,"maxLength":8192,"x-utf8-max-bytes":8192,"writeOnly":true,"description":"1..8192 UTF-8 bytes without NUL; write-only."}}),
            json!(["value"]),
        ),
        Operation::Clear
        | Operation::Reload
        | Operation::Health
        | Operation::Ready
        | Operation::Document
        | Operation::Status
        | Operation::Conversations
        | Operation::Conversation
        | Operation::Facts
        | Operation::Rules
        | Operation::DeleteRule
        | Operation::Secrets
        | Operation::DeleteSecret
        | Operation::Reminders
        | Operation::Cancel => (json!({}), json!([])),
    };
    json!({"type":"object","additionalProperties":false,"properties":properties,"required":required})
}
/// Generate a document without inheriting authentication on public probes.
///
/// `info.version` is bound to the workspace package version so release bumps propagate automatically.
#[must_use]
pub fn document() -> Value {
    let mut paths = std::collections::BTreeMap::<&str, Map<String, Value>>::new();
    for route in ROUTE_MANIFEST {
        let mut operation = Map::new();
        operation.insert(
            "operationId".into(),
            json!(format!("{:?}", route.operation)),
        );
        operation.insert(
            "security".into(),
            if route.public() {
                json!([])
            } else {
                json!([{"bearerAuth":[]}])
            },
        );
        operation.insert("parameters".into(), json!(parameters(route.operation)));
        operation.insert("responses".into(), responses::describe(route));
        if route.body_limit > 0 {
            let body = json!({
                "required":route.method!=Method::POST,"x-max-bytes":route.body_limit,
                "content":{"application/json":{"schema":request_schema(route.operation)}}
            });
            operation.insert("requestBody".into(), body);
        }
        paths.entry(route.path).or_default().insert(
            route.method.as_str().to_ascii_lowercase(),
            Value::Object(operation),
        );
    }
    json!({
        "openapi":"3.1.0","info":{"title":"Solen control API","version":env!("CARGO_PKG_VERSION")},"paths":paths,
        "components":{
            "securitySchemes":{"bearerAuth":{"type":"http","scheme":"bearer"}},
            "responses":{"ControlError":responses::error()}
        }
    })
}

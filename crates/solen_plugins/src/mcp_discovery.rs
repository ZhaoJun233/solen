//! Discovery is transactional: validate even unlisted tools before applying policy.
use std::{collections::BTreeSet, time::Duration};

use serde::Deserialize;
use serde_json::{Value, json};
use solen_core::{
    error::SolenError,
    policy::ToolMutability,
    ports::{DEFAULT_TOOL_TIMEOUT_MS, ToolName, ToolSpec},
};

#[cfg(test)]
pub(crate) mod tests;

const MAX_PAGES: usize = 32;
const MAX_TOOLS: usize = 4096;
const MAX_DIRECTORY_BYTES: usize = 4 * 1024 * 1024;

/// Count transport bytes before parsing, including SSE framing and stdio notifications.
pub(crate) struct ResponseBudget(usize);

impl ResponseBudget {
    pub(crate) fn cap(&self, local: usize) -> usize {
        self.0.min(local)
    }

    pub(crate) fn charge(&mut self, bytes: usize) -> Result<(), SolenError> {
        self.0 = self
            .0
            .checked_sub(bytes)
            .ok_or_else(|| invalid("tool directory byte limit exceeded"))?;
        Ok(())
    }
}
const MAX_DURATION: Duration = Duration::from_mins(1);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Page {
    tools: Vec<Tool>,
    // Explicit null is not an absent cursor.
    #[serde(default, deserialize_with = "deserialize_cursor")]
    next_cursor: Option<String>,
}

fn deserialize_cursor<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Tool {
    name: ToolName,
    description: Option<String>,
    input_schema: Value,
}

fn invalid(detail: &str) -> SolenError {
    SolenError::Permanent {
        component: "mcp_discovery",
        detail: detail.to_owned(),
    }
}

fn valid_schema(schema: &Value) -> bool {
    schema.get("type").and_then(Value::as_str) == Some("object")
        && schema.get("properties").is_none_or(Value::is_object)
        && schema.get("required").is_none_or(|keys| {
            keys.as_array()
                .is_some_and(|a| a.iter().all(Value::is_string))
        })
}

pub(crate) async fn discover<Fut>(
    component: &'static str,
    timeout: Duration,
    allowed: &BTreeSet<String>,
    read_only: &BTreeSet<String>,
    mut request: impl FnMut(Value, ResponseBudget) -> Fut,
) -> Result<Vec<ToolSpec>, SolenError>
where
    Fut: Future<Output = Result<(Value, ResponseBudget), SolenError>> + Send,
{
    let deadline = tokio::time::Instant::now()
        .checked_add(timeout.min(MAX_DURATION))
        .ok_or_else(|| invalid("invalid discovery deadline"))?;
    let mut params = json!({});
    let mut cursors = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut tools = Vec::new();
    let mut remaining = ResponseBudget(MAX_DIRECTORY_BYTES);
    for _ in 0..MAX_PAGES {
        let (raw, budget) =
            match tokio::time::timeout_at(deadline, request(params, remaining)).await {
                Err(_) | Ok(Err(SolenError::Timeout { .. })) => {
                    return Err(SolenError::Timeout { component });
                }
                Ok(result) => result?,
            };
        remaining = budget;
        // Serde structs also accept positional sequences; MCP requires objects.
        let items = raw
            .get("tools")
            .and_then(Value::as_array)
            .ok_or_else(|| invalid("expected tools array"))?;
        if items.len() > MAX_TOOLS.saturating_sub(tools.len())
            || !items.iter().all(Value::is_object)
        {
            return Err(invalid("invalid or oversized tool list"));
        }
        let page: Page =
            serde_json::from_value(raw).map_err(|_decode| invalid("invalid tools/list result"))?;
        for tool in page.tools {
            if !valid_schema(&tool.input_schema) || !names.insert(tool.name.as_str().to_owned()) {
                return Err(invalid("invalid inputSchema or duplicate MCP tool"));
            }
            tools.push(tool);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(SolenError::Timeout { component });
        }
        let Some(cursor) = page.next_cursor else {
            let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(DEFAULT_TOOL_TIMEOUT_MS);
            return Ok(tools
                .into_iter()
                .filter(|t| allowed.contains(t.name.as_str()))
                .map(|tool| {
                    let mutability = if read_only.contains(tool.name.as_str()) {
                        ToolMutability::ReadOnly
                    } else {
                        ToolMutability::Mutating
                    };
                    ToolSpec {
                        name: tool.name,
                        description: tool
                            .description
                            .as_deref()
                            .unwrap_or("External MCP tool")
                            .chars()
                            .take(crate::MAX_TOOL_DESCRIPTION_CHARS + 1)
                            .collect(),
                        input_schema: tool.input_schema,
                        mutability,
                        timeout_ms,
                    }
                })
                .collect());
        };
        if cursor.trim().is_empty() || !cursors.insert(cursor.clone()) {
            return Err(invalid("empty or repeated MCP cursor"));
        }
        params = json!({"cursor": cursor});
    }
    Err(invalid("tool directory page limit exceeded"))
}

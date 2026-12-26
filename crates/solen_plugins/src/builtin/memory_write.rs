use super::read_now_unix;
use serde_json::Value;
use solen_core::error::SolenError;
use solen_core::ports::MemoryFact;
use solen_core::ports::{ToolCallContext, ToolOutput};

use super::BuiltinToolsProvider;

impl BuiltinToolsProvider {
    pub(super) async fn run_memory_write(
        &self,
        ctx: &ToolCallContext,
        arguments: &Value,
    ) -> Result<ToolOutput, SolenError> {
        if ctx.conversation_key.is_official() {
            return Err(SolenError::PolicyDenied {
                component: "builtin",
                reason: "official_memory_write_forbidden",
            });
        }
        // Security invariant: reject any LLM attempt to inject or override a foreign scope_key or conversation_key.
        for field in ["scope_key", "conversation_key"] {
            if let Some(requested_scope) = arguments.get(field).and_then(Value::as_str)
                && requested_scope != ctx.conversation_key.as_str()
            {
                return Err(SolenError::PolicyDenied {
                    component: "builtin.memory_write",
                    reason: "cross_scope_memory_write_forbidden",
                });
            }
        }
        let Some(memory_repo) = self.deps.memory_repo.as_ref() else {
            return Err(SolenError::Internal {
                component: "builtin.memory_write",
                detail: "memory repository is not configured".to_owned(),
            });
        };
        let content = arguments
            .get("content")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| SolenError::Permanent {
                component: "builtin.memory_write",
                detail: "missing non-empty 'content' argument".to_owned(),
            })?;
        if content.len() > self.config.builtin.memory_write.max_fact_bytes {
            return Err(SolenError::Permanent {
                component: "builtin.memory_write",
                detail: format!(
                    "memory fact content exceeds {} bytes",
                    self.config.builtin.memory_write.max_fact_bytes
                ),
            });
        }
        let category = arguments
            .get("category")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("note")
            .chars()
            .take(48)
            .collect::<String>();
        let subject_id = arguments
            .get("subject_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| Some(ctx.caller_id.clone()));

        let now_unix = read_now_unix(&*self.deps.time_source);
        let fact = MemoryFact {
            id: 0,
            // Hard-locked to the active conversation scope; never controllable by LLM arguments.
            scope_key: ctx.conversation_key.clone(),
            subject_id,
            category,
            content: content.to_owned(),
            updated_unix: now_unix,
        };
        let fact_id = memory_repo.write_fact(&fact).await?;
        let summary = format!("Saved memory fact #{fact_id} in current conversation scope.");
        Ok(ToolOutput::ok_bounded(&summary, ctx.max_output_bytes))
    }
}

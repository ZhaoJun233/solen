//! Stage 4 fixed token-budget context assembler and async `fast`-model summary compaction.

use std::sync::Arc;

use solen_core::channel::ConversationKey;
use solen_core::config::EngineSettings;
use solen_core::content::ContentBlock;
use solen_core::error::{ChatRejection, SolenError};
use solen_core::ports::{
    CancelTokenPort, ConversationRecord, ConversationRepo, ConversationSummary, InboundMessage,
    LlmMessage, LlmProviderPort, LlmRequest, MemoryRepo, StoredMessage, ToolSpec,
};
use solen_core::redaction::redact_text_shape;

/// Rough token cost reserved per inline image block when enforcing the prompt budget.
const TOKENS_PER_IMAGE_BLOCK: usize = 256;

/// Assembled prompt ready for Stage 5 LLM dispatch.
#[derive(Debug, Clone)]
pub struct AssembledContext {
    /// Complete [`LlmRequest`] fitting inside `EngineSettings::context_token_budget`.
    pub request: LlmRequest,
    /// Approximate estimated token count of the assembled messages.
    pub estimated_tokens: usize,
    /// Highest message ID already covered by the stored rolling summary (0 if none).
    pub summary_covered_until_id: i64,
    history_count: usize,
    system_boundaries: Vec<usize>,
}

fn tool_tokens(tools: &[ToolSpec]) -> usize {
    tools.iter().fold(0usize, |total, tool| {
        total
            .saturating_add(estimate_text_tokens(tool.name.as_str()))
            .saturating_add(estimate_text_tokens(&tool.description))
            .saturating_add(estimate_text_tokens(&tool.input_schema.to_string()))
    })
}

fn message_tokens(message: &LlmMessage) -> usize {
    let blocks = estimate_blocks_tokens(&message.blocks)
        .saturating_add(
            message
                .tool_call_id
                .as_deref()
                .map_or(0, estimate_text_tokens),
        )
        .saturating_add(message.tool_name.as_deref().map_or(0, estimate_text_tokens));
    message.tool_calls.iter().fold(blocks, |total, call| {
        total
            .saturating_add(estimate_text_tokens(&call.call_id))
            .saturating_add(estimate_text_tokens(&call.tool_name))
            .saturating_add(estimate_text_tokens(&call.arguments.to_string()))
    })
}

fn request_tokens(request: &LlmRequest) -> usize {
    request
        .messages
        .iter()
        .map(message_tokens)
        .fold(tool_tokens(&request.tools), usize::saturating_add)
}

impl AssembledContext {
    /// Only the initial history and appended system sections may be evicted. Tool pairs are mandatory.
    pub(crate) fn fit_request(&mut self, budget: usize) -> Result<(), SolenError> {
        let mut used = request_tokens(&self.request);
        if used <= budget {
            self.estimated_tokens = used;
            return Ok(());
        }
        let mut remove = 0usize;
        for old in self
            .request
            .messages
            .iter()
            .skip(1)
            .take(self.history_count)
        {
            if used <= budget {
                break;
            }
            used = used.saturating_sub(message_tokens(old));
            remove = remove.saturating_add(1);
        }
        self.request.messages.drain(1..=remove);
        self.history_count = self.history_count.saturating_sub(remove);
        if let Some(ContentBlock::Text { text }) = self
            .request
            .messages
            .first_mut()
            .and_then(|msg| msg.blocks.first_mut())
        {
            while used > budget {
                let Some(boundary) = self.system_boundaries.pop() else {
                    break;
                };
                used = used.saturating_sub(estimate_text_tokens(text).max(1));
                text.truncate(boundary);
                used = used.saturating_add(estimate_text_tokens(text).max(1));
            }
        }
        self.estimated_tokens = request_tokens(&self.request);
        if self.estimated_tokens > budget {
            return Err(ChatRejection::ContextBudgetExceeded.into());
        }
        Ok(())
    }
}

fn append_optional(text: &mut String, boundaries: &mut Vec<usize>, section: &str, limit: usize) {
    let start = text.len();
    text.push_str(section);
    if estimate_text_tokens(text).max(1) <= limit {
        boundaries.push(start);
    } else {
        text.truncate(start);
    }
}

/// Estimates token count conservatively from UTF-8 character count (`ceil(chars / 4)`).
#[must_use]
pub fn estimate_text_tokens(text: &str) -> usize {
    let chars = text.chars().count();
    chars.saturating_add(3) / 4
}

/// Estimates token cost for a slice of multimodal [`ContentBlock`]s.
#[must_use]
pub fn estimate_blocks_tokens(blocks: &[ContentBlock]) -> usize {
    let mut total: usize = 0;
    for block in blocks {
        let cost = match block {
            ContentBlock::Text { text } => estimate_text_tokens(text),
            ContentBlock::QuoteRef {
                quoted_message_id,
                preview,
            } => estimate_text_tokens(quoted_message_id)
                .saturating_add(preview.as_deref().map_or(0, estimate_text_tokens)),
            ContentBlock::ImageRef { .. } | ContentBlock::Image { .. } => TOKENS_PER_IMAGE_BLOCK,
        };
        total = total.saturating_add(cost);
    }
    total.max(1)
}

/// Extracts plain searchable text from inbound [`ContentBlock`]s for FTS5 memory recall.
#[must_use]
pub fn extract_query_text(blocks: &[ContentBlock]) -> String {
    let mut parts = Vec::new();
    for block in blocks {
        match block {
            ContentBlock::Text { text } => {
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    parts.push(trimmed.to_owned());
                }
            }
            ContentBlock::QuoteRef {
                preview: Some(snippet),
                ..
            } => {
                let trimmed = snippet.trim();
                if !trimmed.is_empty() {
                    parts.push(trimmed.to_owned());
                }
            }
            ContentBlock::QuoteRef { preview: None, .. }
            | ContentBlock::ImageRef { .. }
            | ContentBlock::Image { .. } => {}
        }
    }
    parts.join(" ")
}

fn persona_prompt(settings: &EngineSettings, conversation: Option<&ConversationRecord>) -> String {
    let mut prompt = settings.system_prompt.clone();
    if let Some(persona) = conversation.and_then(|c| c.persona_id.as_deref())
        && !persona.trim().is_empty()
    {
        prompt.push_str("\nActive persona: ");
        prompt.push_str(persona.trim());
    }
    prompt
}

/// Assembles persona + rolling summary + scoped FTS5 memory recall + sliding-window history
/// within `settings.context_token_budget`.
///
/// # Errors
/// Rejects mandatory content over budget and propagates storage read failures.
pub async fn assemble_context(
    settings: &EngineSettings,
    conversation: Option<&ConversationRecord>,
    inbound: &InboundMessage,
    visible_tools: Vec<ToolSpec>,
    conv_repo: &dyn ConversationRepo,
    memory_repo: &dyn MemoryRepo,
) -> Result<AssembledContext, SolenError> {
    let budget = settings.context_token_budget;
    let mut system_boundaries = Vec::new();
    let mut messages = Vec::new();

    // 1. Persona system prompt.
    let mut system_text = persona_prompt(settings, conversation);

    let current_msg = LlmMessage::new("user", inbound.blocks.clone());
    let reserved = message_tokens(&current_msg).saturating_add(tool_tokens(&visible_tools));
    let system_limit = budget.saturating_sub(reserved);
    if estimate_text_tokens(&system_text).max(1) > system_limit {
        return Err(ChatRejection::ContextBudgetExceeded.into());
    }

    // 2. Rolling summary (if present).
    let summary = memory_repo.get_summary(&inbound.conversation_key).await?;
    let summary_covered_until_id = summary.as_ref().map_or(0, |s| s.covered_until_msg_id);
    if let Some(ref rolling) = summary
        && !rolling.summary_text.trim().is_empty()
    {
        append_optional(
            &mut system_text,
            &mut system_boundaries,
            &format!("\n\nConversation summary:\n{}", rolling.summary_text.trim()),
            system_limit,
        );
    }

    // 3. On-demand FTS5 memory recall strictly scoped to `inbound.conversation_key`.
    let mut recall_query = extract_query_text(&inbound.blocks);
    recall_query.truncate(recall_query.floor_char_boundary(256));
    if !inbound.conversation_key.is_official()
        && !recall_query.is_empty()
        && settings.memory_recall_limit > 0
    {
        let facts = memory_repo
            .search_facts(
                &inbound.conversation_key,
                &recall_query,
                settings.memory_recall_limit.min(100),
            )
            .await?;
        let before_facts = system_boundaries.len();
        for fact in facts {
            let header = if system_boundaries.len() == before_facts {
                "\n\nRelevant scoped memory facts:"
            } else {
                ""
            };
            append_optional(
                &mut system_text,
                &mut system_boundaries,
                &format!("{header}\n- [{}] {}", fact.category, fact.content),
                system_limit,
            );
        }
    }

    let system_msg = LlmMessage::new("system", vec![ContentBlock::Text { text: system_text }]);
    let history_budget = system_limit.saturating_sub(message_tokens(&system_msg));
    messages.push(system_msg);

    // 4. Sliding-window recent messages (keep newest messages first within remaining budget).
    let recent = conv_repo
        .recent_messages(&inbound.conversation_key, settings.recent_window_messages)
        .await?;
    let mut selected_history: Vec<LlmMessage> = Vec::new();
    let mut history_tokens: usize = 0;
    for stored in recent.into_iter().rev() {
        let candidate = LlmMessage::new(
            stored.role,
            vec![ContentBlock::Text {
                text: stored.content,
            }],
        );
        let cost = estimate_blocks_tokens(&candidate.blocks);
        if history_tokens.saturating_add(cost) > history_budget {
            break;
        }
        history_tokens = history_tokens.saturating_add(cost);
        selected_history.push(candidate);
    }
    selected_history.reverse();
    let history_count = selected_history.len();
    messages.extend(selected_history);

    // 5. Current inbound message.
    messages.push(current_msg);

    let model_alias = inbound
        .model_alias
        .clone()
        .or_else(|| conversation.and_then(|c| c.model_override.clone()))
        .unwrap_or_else(|| "default".to_owned());

    let mut assembled = AssembledContext {
        history_count,
        system_boundaries,
        request: LlmRequest {
            model_alias,
            messages,
            tools: visible_tools,
            max_output_tokens: None,
            turn_budget: None,
        },
        estimated_tokens: 0,
        summary_covered_until_id,
    };
    assembled.fit_request(budget)?;
    Ok(assembled)
}

/// Parameters controlling a single background rolling-summary compaction job.
pub struct SummaryCompactionRequest {
    /// Same input ceiling as foreground completions.
    pub context_token_budget: usize,
    /// Target conversation scope key.
    pub key: ConversationKey,
    /// Fallback `covered_until_msg_id` floor when no summary row is cached yet.
    pub fallback_covered_until_id: i64,
    /// Minimum unsummarized message count required to trigger `fast` compaction.
    pub trigger_threshold: usize,
    /// Wall-clock Unix timestamp (seconds) recorded on the updated summary row.
    pub updated_unix: i64,
}

/// Checks if unsummarized messages exceed `trigger_threshold` and updates
/// `conversation_summaries` via the `fast` logical model alias without writing to `memory_facts`.
pub async fn maybe_compact_summary(
    params: SummaryCompactionRequest,
    conv_repo: Arc<dyn ConversationRepo>,
    memory_repo: Arc<dyn MemoryRepo>,
    llm: Arc<dyn LlmProviderPort>,
    cancel: Option<&dyn CancelTokenPort>,
    commit_gate: &tokio::sync::Mutex<()>,
) {
    let SummaryCompactionRequest {
        context_token_budget,
        key,
        fallback_covered_until_id,
        trigger_threshold,
        updated_unix,
    } = params;
    if trigger_threshold == 0 || cancel.is_some_and(CancelTokenPort::is_cancelled) {
        return;
    }

    // Re-read latest persisted summary pointer so consecutive turns never compact stale ranges.
    let existing_summary = match memory_repo.get_summary(&key).await {
        Ok(found) => found,
        Err(err) => {
            aster_forge_logging::warn!(
                scope = %redact_text_shape(key.as_str()),
                error_kind = err.kind().as_str(),
                "failed reading existing summary for async summary compaction"
            );
            return;
        }
    };
    let covered_until_id = existing_summary
        .as_ref()
        .map_or(fallback_covered_until_id, |s| {
            s.covered_until_msg_id.max(fallback_covered_until_id)
        });

    let pending: Vec<StoredMessage> = match conv_repo
        .messages_after(&key, covered_until_id, trigger_threshold.saturating_add(16))
        .await
    {
        Ok(msgs) => msgs,
        Err(err) => {
            aster_forge_logging::warn!(
                scope = %redact_text_shape(key.as_str()),
                error_kind = err.kind().as_str(),
                "failed reading unsummarized messages for async summary compaction"
            );
            return;
        }
    };
    if pending.len() < trigger_threshold || cancel.is_some_and(CancelTokenPort::is_cancelled) {
        return;
    }
    let Some(last_msg_id) = pending.last().map(|m| m.id) else {
        return;
    };

    let prompt = build_summary_prompt(
        existing_summary.as_ref().map(|s| s.summary_text.as_str()),
        &pending,
    );

    let request = LlmRequest {
        model_alias: if llm.has_model_alias("fast") {
            "fast"
        } else {
            "default"
        }
        .to_owned(),
        messages: vec![LlmMessage::new(
            "user",
            vec![ContentBlock::Text { text: prompt }],
        )],
        tools: Vec::new(),
        max_output_tokens: Some(512),
        turn_budget: None,
    };

    if request_tokens(&request) > context_token_budget {
        return;
    }
    let generation = llm.complete_generation(&request, None, cancel).await;
    match generation.and_then(solen_core::ports::LlmGeneration::into_complete) {
        Ok(resp) if resp.tool_calls.is_empty() && !resp.text.trim().is_empty() => {
            // Serialize only the final validation and write with clear; never hold across generation.
            let _commit = commit_gate.lock().await;
            if cancel.is_some_and(CancelTokenPort::is_cancelled) {
                return;
            }
            let summary = ConversationSummary {
                conversation_key: key.clone(),
                summary_text: resp.text.trim().to_owned(),
                covered_until_msg_id: last_msg_id,
                updated_unix,
            };
            if let Err(err) = memory_repo.upsert_summary(&summary).await {
                aster_forge_logging::warn!(
                    scope = %redact_text_shape(key.as_str()),
                    error_kind = err.kind().as_str(),
                    "failed persisting rolling conversation summary"
                );
            }
        }
        Ok(_) => {}
        Err(err) => {
            aster_forge_logging::warn!(
                scope = %redact_text_shape(key.as_str()),
                error_kind = err.kind().as_str(),
                "async fast-model summary compaction skipped due to provider error"
            );
        }
    }
}

fn build_summary_prompt(previous_summary: Option<&str>, pending: &[StoredMessage]) -> String {
    let mut prompt = String::from(
        "Summarize the following conversation concisely, preserving key facts and decisions:\n",
    );
    if let Some(prev) = previous_summary
        && !prev.trim().is_empty()
    {
        prompt.push_str("\nPrevious summary:\n");
        prompt.push_str(prev.trim());
        prompt.push('\n');
    }
    prompt.push_str("\nNew messages:\n");
    for msg in pending {
        prompt.push_str(&msg.role);
        prompt.push_str(": ");
        prompt.push_str(&msg.content);
        prompt.push('\n');
    }
    prompt
}

//! Stage 4 fixed token-budget context assembler and async `fast`-model summary compaction.

pub(crate) mod summary;
pub use summary::maybe_compact_summary;

use solen_core::channel::{ChannelKind, ConversationKey};
use solen_core::config::EngineSettings;
use solen_core::content::ContentBlock;
use solen_core::error::{ChatRejection, SolenError};
use solen_core::ports::{
    ConversationRecord, ConversationRepo, InboundMessage, LlmMessage, LlmRequest, MemoryRepo,
    ToolSpec,
};

/// Rough token cost reserved per inline image block when enforcing the prompt budget.
const TOKENS_PER_IMAGE_BLOCK: usize = 256;

/// Low-token boundary hint appended optionally to the first system message on external channels
/// when no tools are visible for the turn.
const EMPTY_TOOLS_HINT: &str =
    "\n\nNo tools are available in this session. Answer directly without invoking tools.";

/// Static convergence instruction placed in the first system message when an external chat turn
/// with zero visible tools returns a hallucinated tool call.
pub(crate) const EMPTY_TOOL_CONVERGENCE_DIRECTIVE: &str = "\n\nNo tools are available in this session. Do not call any tools; provide your final answer directly in plain text.";

/// Optional prompt hint appended on unaddressed follow-up/interjection turns allowing silent yield.
const NO_REPLY_YIELD_HINT: &str = "\n\nYou were not directly mentioned in this group message. If replying is unnecessary or would interrupt, respond with exactly [NO_REPLY].";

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
    empty_tools_hint_start: Option<usize>,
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
                if self
                    .empty_tools_hint_start
                    .is_some_and(|start| boundary <= start)
                {
                    self.empty_tools_hint_start = None;
                }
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

    /// Replaces any optional empty-tools hint and appends the static convergence directive into
    /// the first `system` message while preserving base persona and enforcing `budget`.
    ///
    /// Fails closed with [`ChatRejection::ContextBudgetExceeded`] if even after evicting all
    /// optional history and optional system sections the directive does not fit alongside the base
    /// persona and mandatory user turn.
    pub(crate) fn apply_empty_tool_convergence(&mut self, budget: usize) -> Result<(), SolenError> {
        self.request.tools.clear();
        if let Some(hint_start) = self.empty_tools_hint_start.take()
            && self.system_boundaries.last() == Some(&hint_start)
        {
            if let Some(ContentBlock::Text { text }) = self
                .request
                .messages
                .first_mut()
                .and_then(|msg| msg.blocks.first_mut())
                && hint_start <= text.len()
                && text.is_char_boundary(hint_start)
            {
                text.truncate(hint_start);
            }
            self.system_boundaries
                .retain(|boundary| *boundary < hint_start);
        }

        // Reserve room for the directive before appending so optional system sections can be
        // evicted without truncating the newly appended convergence directive.
        let directive_overhead = estimate_text_tokens(EMPTY_TOOL_CONVERGENCE_DIRECTIVE).max(1);
        let projected_over = |req: &LlmRequest| -> usize {
            let current_sys = req
                .messages
                .first()
                .and_then(|m| m.blocks.first())
                .and_then(|b| match b {
                    ContentBlock::Text { text } => Some(text.as_str()),
                    ContentBlock::Image { .. }
                    | ContentBlock::ImageRef { .. }
                    | ContentBlock::QuoteRef { .. } => None,
                })
                .unwrap_or("");
            let non_sys: usize = req
                .messages
                .iter()
                .skip(1)
                .map(message_tokens)
                .fold(0usize, usize::saturating_add);
            let with_dir = estimate_text_tokens(current_sys)
                .saturating_add(directive_overhead)
                .max(1);
            non_sys.saturating_add(with_dir)
        };

        let mut used = projected_over(&self.request);
        if used > budget {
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
        }

        let non_system_tokens: usize = self
            .request
            .messages
            .iter()
            .skip(1)
            .map(message_tokens)
            .fold(0usize, usize::saturating_add);

        if let Some(ContentBlock::Text { text }) = self
            .request
            .messages
            .first_mut()
            .and_then(|msg| msg.blocks.first_mut())
        {
            while non_system_tokens.saturating_add(
                estimate_text_tokens(text)
                    .saturating_add(directive_overhead)
                    .max(1),
            ) > budget
            {
                let Some(boundary) = self.system_boundaries.pop() else {
                    break;
                };
                text.truncate(boundary);
            }
            text.push_str(EMPTY_TOOL_CONVERGENCE_DIRECTIVE);
        } else {
            return Err(ChatRejection::ContextBudgetExceeded.into());
        }

        self.estimated_tokens = request_tokens(&self.request);
        if self.estimated_tokens > budget {
            return Err(ChatRejection::ContextBudgetExceeded.into());
        }
        Ok(())
    }

    /// Optionally appends the `[NO_REPLY]` yield instruction for unaddressed group turns if it
    /// fits within `budget`, participating in normal `system_boundaries` eviction.
    pub(crate) fn append_optional_no_reply_hint(&mut self, budget: usize) {
        let non_system_tokens: usize = self
            .request
            .messages
            .iter()
            .skip(1)
            .map(message_tokens)
            .fold(tool_tokens(&self.request.tools), usize::saturating_add);
        let system_limit = budget.saturating_sub(non_system_tokens);
        if let Some(ContentBlock::Text { text }) = self
            .request
            .messages
            .first_mut()
            .and_then(|msg| msg.blocks.first_mut())
        {
            append_optional(
                text,
                &mut self.system_boundaries,
                NO_REPLY_YIELD_HINT,
                system_limit,
            );
        }
        self.estimated_tokens = request_tokens(&self.request);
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

async fn append_scoped_memory_facts(
    settings: &EngineSettings,
    inbound: &InboundMessage,
    memory_repo: &dyn MemoryRepo,
    system_text: &mut String,
    system_boundaries: &mut Vec<usize>,
    system_limit: usize,
) -> Result<(), SolenError> {
    let mut recall_query = extract_query_text(&inbound.blocks);
    recall_query.truncate(recall_query.floor_char_boundary(256));
    if inbound.conversation_key.is_official()
        || recall_query.is_empty()
        || settings.memory_recall_limit == 0
    {
        return Ok(());
    }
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
            system_text,
            system_boundaries,
            &format!("{header}\n- [{}] {}", fact.category, fact.content),
            system_limit,
        );
    }
    Ok(())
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
    append_scoped_memory_facts(
        settings,
        inbound,
        memory_repo,
        &mut system_text,
        &mut system_boundaries,
        system_limit,
    )
    .await?;

    // 3b. External chat channels with zero visible tools get a trimmable boundary hint.
    let mut empty_tools_hint_start = None;
    if inbound.channel != ChannelKind::Local && visible_tools.is_empty() {
        let before = system_boundaries.len();
        append_optional(
            &mut system_text,
            &mut system_boundaries,
            EMPTY_TOOLS_HINT,
            system_limit,
        );
        if system_boundaries.len() > before {
            empty_tools_hint_start = system_boundaries.last().copied();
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
        empty_tools_hint_start,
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
    /// Compatibility only. The persisted summary is the sole authority for coverage.
    pub fallback_covered_until_id: i64,
    /// Minimum unsummarized message count required to trigger `fast` compaction.
    pub trigger_threshold: usize,
    /// Wall-clock Unix timestamp (seconds) recorded on the updated summary row.
    pub updated_unix: i64,
}

//! Only complete, contiguous message prefixes advance durable coverage. Partial folds are disposable.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use aster_forge_logging::warn;
use solen_core::channel::ConversationKey;
use solen_core::content::ContentBlock;
use solen_core::error::SolenError;
use solen_core::ports::{
    CancelTokenPort, ConversationRepo, ConversationSummary, LlmMessage, LlmProviderPort,
    LlmRequest, MemoryRepo, StoredMessage,
};
use solen_core::redaction::redact_text_shape;
use tokio::sync::Mutex as CommitGate;

use super::{SummaryCompactionRequest, estimate_text_tokens, request_tokens};

const MAX_LLM_CALLS_PER_TRIGGER: usize = 8;
const MAX_TRACKED_SUMMARY_FOLDS: usize = 256;

#[derive(Clone, Default)]
struct Progress {
    folded_chars: usize,
    segments_completed: usize,
    carry_summary: String,
}

#[derive(Clone)]
enum PendingSummaryFold {
    ReadyForPending { carry_summary: String },
    Message { message_id: i64, progress: Progress },
    ExistingSummary(Progress),
}

struct Checkpoint {
    epoch: u64,
    base_covered_until_id: i64,
    last_touched_seq: u64,
    fold: PendingSummaryFold,
}

#[derive(Default)]
pub(crate) struct SummaryFoldCache {
    entries: BTreeMap<ConversationKey, Checkpoint>,
    sequence: u64,
}

impl SummaryFoldCache {
    #[cfg(test)]
    pub(crate) fn contains(&self, key: &ConversationKey) -> bool {
        self.entries.contains_key(key)
    }

    pub(crate) fn remove(&mut self, key: &ConversationKey) {
        self.entries.remove(key);
    }

    fn resume(
        &mut self,
        key: &ConversationKey,
        epoch: u64,
        base: i64,
        first_id: i64,
    ) -> Option<PendingSummaryFold> {
        let entry = self.entries.get_mut(key)?;
        if entry.epoch != epoch
            || entry.base_covered_until_id != base
            || matches!(entry.fold, PendingSummaryFold::Message { message_id,.. } if message_id != first_id)
        {
            self.remove(key);
            return None;
        }
        self.sequence = self.sequence.saturating_add(1);
        entry.last_touched_seq = self.sequence;
        Some(entry.fold.clone())
    }

    fn save(&mut self, key: &ConversationKey, epoch: u64, base: i64, fold: PendingSummaryFold) {
        if self.entries.len() >= MAX_TRACKED_SUMMARY_FOLDS
            && !self.entries.contains_key(key)
            && let Some(evicted) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_touched_seq)
                .map(|(key, _)| key.clone())
        {
            self.remove(&evicted);
            warn!(
                scope = %redact_text_shape(evicted.as_str()),
                stage = "summary_fold_cache_evicted",
                max_entries = MAX_TRACKED_SUMMARY_FOLDS,
                "discarding resumable summary checkpoint"
            );
        }
        self.sequence = self.sequence.saturating_add(1);
        self.entries.insert(
            key.clone(),
            Checkpoint {
                epoch,
                base_covered_until_id: base,
                last_touched_seq: self.sequence,
                fold,
            },
        );
    }
}

pub(crate) fn summary_state_error() -> SolenError {
    SolenError::Internal {
        component: "engine",
        detail: "summary state unavailable".into(),
    }
}

#[derive(Clone, Copy)]
pub(crate) struct SummaryFoldContext<'a> {
    pub(crate) epochs: &'a Mutex<BTreeMap<ConversationKey, u64>>,
    pub(crate) folds: &'a Mutex<SummaryFoldCache>,
    pub(crate) expected_clear_epoch: u64,
}

impl SummaryFoldContext<'_> {
    fn cache(&self) -> Result<std::sync::MutexGuard<'_, SummaryFoldCache>, SolenError> {
        self.folds.lock().map_err(|_poisoned| summary_state_error())
    }
}

/// Compacts complete message prefixes with at most eight model calls. This stateless entry
/// cannot resume unfinished oversized inputs; only the supervisor retains progress across jobs.
pub async fn maybe_compact_summary(
    params: SummaryCompactionRequest,
    conv_repo: Arc<dyn ConversationRepo>,
    memory_repo: Arc<dyn MemoryRepo>,
    llm: Arc<dyn LlmProviderPort>,
    cancel: Option<&dyn CancelTokenPort>,
    commit_gate: &CommitGate<()>,
) {
    compact_summary_core(
        params,
        &*conv_repo,
        &*memory_repo,
        &*llm,
        cancel,
        commit_gate,
        None,
    )
    .await;
}

pub(crate) async fn compact_summary_with_state(
    params: SummaryCompactionRequest,
    conv_repo: &dyn ConversationRepo,
    memory_repo: &dyn MemoryRepo,
    llm: &dyn LlmProviderPort,
    cancel: Option<&dyn CancelTokenPort>,
    commit_gate: &CommitGate<()>,
    state: SummaryFoldContext<'_>,
) {
    compact_summary_core(
        params,
        conv_repo,
        memory_repo,
        llm,
        cancel,
        commit_gate,
        Some(state),
    )
    .await;
}

async fn compact_summary_core(
    params: SummaryCompactionRequest,
    conv_repo: &dyn ConversationRepo,
    memory_repo: &dyn MemoryRepo,
    llm: &dyn LlmProviderPort,
    cancel: Option<&dyn CancelTokenPort>,
    commit_gate: &CommitGate<()>,
    state: Option<SummaryFoldContext<'_>>,
) {
    if params.trigger_threshold == 0 || cancel.is_some_and(CancelTokenPort::is_cancelled) {
        return;
    }
    let budget = params.context_token_budget;
    let mut job = Job {
        params: &params,
        llm,
        cancel,
        commit_gate,
        state,
        budget,
        carry_cap: (budget / 3).min(1024).min(budget.saturating_sub(64)),
        calls_left: MAX_LLM_CALLS_PER_TRIGGER,
    };
    if let Err(Stop::Failure(error)) = job.run(conv_repo, memory_repo).await {
        warn!(
            scope = %redact_text_shape(params.key.as_str()),
            error_kind = error.kind().as_str(),
            "rolling summary compaction failed"
        );
    }
}

struct Job<'a> {
    params: &'a SummaryCompactionRequest,
    llm: &'a dyn LlmProviderPort,
    cancel: Option<&'a dyn CancelTokenPort>,
    commit_gate: &'a CommitGate<()>,
    state: Option<SummaryFoldContext<'a>>,
    budget: usize,
    carry_cap: usize,
    calls_left: usize,
}

enum Stop {
    Halt,
    Failure(SolenError),
}
impl From<SolenError> for Stop {
    fn from(error: SolenError) -> Self {
        Self::Failure(error)
    }
}

type Step<T> = Result<T, Stop>;

fn prompt(carry: &str) -> String {
    let mut text = String::from(
        "Summarize the following conversation concisely, preserving key facts and decisions:\n",
    );
    if !carry.trim().is_empty() {
        text.push_str("\nPrevious summary:\n");
        text.push_str(carry.trim());
        text.push('\n');
    }
    text.push_str("\nNew messages:\n");
    text
}

impl Job<'_> {
    fn check_live(&self) -> Step<()> {
        if self.cancel.is_some_and(CancelTokenPort::is_cancelled) {
            return Err(Stop::Halt);
        }
        if let Some(state) = self.state {
            let epochs = state
                .epochs
                .lock()
                .map_err(|_poisoned| summary_state_error())?;
            if epochs.get(&self.params.key).copied().unwrap_or_default()
                != state.expected_clear_epoch
            {
                return Err(Stop::Halt);
            }
        }
        Ok(())
    }

    fn request(&self, text: String) -> LlmRequest {
        LlmRequest {
            model_alias: if self.llm.has_model_alias("fast") {
                "fast"
            } else {
                "default"
            }
            .into(),
            messages: vec![LlmMessage::new("user", vec![ContentBlock::Text { text }])],
            tools: vec![],
            max_output_tokens: Some(u32::try_from((self.budget / 4).clamp(64, 512)).unwrap_or(512)),
            turn_budget: None,
        }
    }

    fn warn(&self, stage: &'static str) -> Stop {
        warn!(
            scope = %redact_text_shape(self.params.key.as_str()),
            stage,
            budget_tokens = self.budget,
            carry_cap = self.carry_cap,
            "rolling summary size boundary"
        );
        Stop::Halt
    }

    async fn invoke_summary_llm(&mut self, request: LlmRequest) -> Step<String> {
        self.check_live()?;
        if self.calls_left == 0 || request_tokens(&request) > self.budget {
            return Err(self.warn("summary_budget_insufficient"));
        }
        self.calls_left = self.calls_left.saturating_sub(1);
        let result = self
            .llm
            .complete_generation(&request, None, self.cancel)
            .await;
        self.check_live()?;
        Ok(result?.into_final_answer()?.text.trim().to_owned())
    }

    async fn summarize(&mut self, request: LlmRequest) -> Step<String> {
        let text = self.invoke_summary_llm(request).await?;
        if estimate_text_tokens(&text) <= self.carry_cap {
            return Ok(text);
        }
        let retry = self.request(prompt(&text));
        if self.calls_left > 0 && request_tokens(&retry) <= self.budget {
            let reduced = self.invoke_summary_llm(retry).await?;
            if estimate_text_tokens(&reduced) <= self.carry_cap {
                return Ok(reduced);
            }
        }
        Err(self.warn("summary_output_exceeded_carry_cap"))
    }

    fn prefix(&self, carry: &str, pending: &[StoredMessage]) -> Option<(i64, LlmRequest)> {
        let mut text = prompt(carry);
        let mut last = None;
        // This request has exactly one text block. Bound scanning before copying a huge row.
        let mut remaining = self
            .budget
            .saturating_mul(4)
            .saturating_sub(text.chars().count());
        for msg in pending {
            let chars = msg
                .role
                .chars()
                .chain(msg.content.chars())
                .take(remaining)
                .count()
                .saturating_add(3);
            if chars > remaining {
                break;
            }
            remaining = remaining.saturating_sub(chars);
            text.push_str(&msg.role);
            text.push_str(": ");
            text.push_str(&msg.content);
            text.push('\n');
            last = Some(msg.id);
        }
        last.map(|id| (id, self.request(text)))
    }

    fn segment(
        &self,
        role: &str,
        progress: &Progress,
        remaining: &std::str::Chars<'_>,
    ) -> Step<(usize, LlmRequest)> {
        let header = format!(
            "{}{role} (segment {}): ",
            prompt(&progress.carry_summary),
            progress.segments_completed.saturating_add(1)
        );
        let mut high = remaining
            .clone()
            .take(self.budget.saturating_mul(4))
            .count();
        let mut low = 1usize;
        let mut best = None;
        while low <= high {
            let mid = low.saturating_add(high.saturating_sub(low) / 2);
            let mut text = header.clone();
            text.extend(remaining.clone().take(mid));
            let req = self.request(text);
            if request_tokens(&req) <= self.budget {
                best = Some((mid, req));
                low = mid.saturating_add(1);
            } else {
                high = mid.saturating_sub(1);
            }
        }
        best.ok_or_else(|| self.warn("summary_budget_insufficient"))
    }

    async fn yield_fold<T>(&self, base: i64, fold: PendingSummaryFold) -> Step<T> {
        let _commit = self.commit_gate.lock().await;
        self.check_live()?;
        if let Some(state) = self.state {
            state
                .cache()?
                .save(&self.params.key, state.expected_clear_epoch, base, fold);
        }
        Err(Stop::Halt)
    }

    async fn fold(
        &mut self,
        base: i64,
        message_id: Option<i64>,
        role: &str,
        text: &str,
        mut progress: Progress,
    ) -> Step<String> {
        let mut remaining = text.chars();
        if progress.folded_chars > 0 {
            remaining.nth(progress.folded_chars.saturating_sub(1));
        }
        if remaining.as_str().is_empty() {
            return Err(self.warn("summary_budget_insufficient"));
        }
        loop {
            let (count, request) = self.segment(role, &progress, &remaining)?;
            progress.carry_summary = self.summarize(request).await?;
            progress.segments_completed = progress.segments_completed.saturating_add(1);
            progress.folded_chars = progress.folded_chars.saturating_add(count);
            remaining.nth(count.saturating_sub(1));
            // Completion wins even when recompression spent the final call.
            if remaining.as_str().is_empty() {
                return Ok(progress.carry_summary);
            }
            if self.calls_left == 0 {
                let fold = if let Some(message_id) = message_id {
                    warn!(
                        scope = %redact_text_shape(self.params.key.as_str()),
                        stage = "oversized_message_fold_yielded",
                        segments_completed = progress.segments_completed,
                        "pausing oversized message fold"
                    );
                    PendingSummaryFold::Message {
                        message_id,
                        progress,
                    }
                } else {
                    PendingSummaryFold::ExistingSummary(progress)
                };
                return self.yield_fold(base, fold).await;
            }
        }
    }

    async fn next_prefix(
        &mut self,
        base: i64,
        existing: &str,
        first: &StoredMessage,
        pending: &[StoredMessage],
    ) -> Step<(i64, String)> {
        let active = if let Some(state) = self.state {
            let _commit = self.commit_gate.lock().await;
            self.check_live()?;
            state
                .cache()?
                .resume(&self.params.key, state.expected_clear_epoch, base, first.id)
        } else {
            None
        };
        let carry = match active {
            Some(PendingSummaryFold::ReadyForPending { carry_summary }) => carry_summary,
            Some(PendingSummaryFold::Message {
                message_id,
                progress,
            }) => {
                let text = self
                    .fold(
                        base,
                        Some(message_id),
                        &first.role,
                        &first.content,
                        progress,
                    )
                    .await?;
                return Ok((message_id, text));
            }
            Some(PendingSummaryFold::ExistingSummary(progress)) => {
                self.fold(base, None, "Previous summary", existing, progress)
                    .await?
            }
            None if estimate_text_tokens(existing) > self.carry_cap => {
                self.warn("oversized_existing_summary");
                self.fold(
                    base,
                    None,
                    "Previous summary",
                    existing,
                    Progress::default(),
                )
                .await?
            }
            None => existing.to_owned(),
        };
        if self.calls_left == 0 {
            return self
                .yield_fold(
                    base,
                    PendingSummaryFold::ReadyForPending {
                        carry_summary: carry,
                    },
                )
                .await;
        }
        if let Some((id, request)) = self.prefix(&carry, pending) {
            return Ok((id, self.summarize(request).await?));
        }
        self.warn("oversized_message");
        let progress = Progress {
            carry_summary: carry,
            ..Progress::default()
        };
        let text = self
            .fold(base, Some(first.id), &first.role, &first.content, progress)
            .await?;
        Ok((first.id, text))
    }

    async fn run(&mut self, conv: &dyn ConversationRepo, memory: &dyn MemoryRepo) -> Step<()> {
        let key = &self.params.key;
        let threshold = self.params.trigger_threshold;
        if self.budget < 96 {
            return Err(self.warn("summary_budget_insufficient"));
        }
        while self.calls_left > 0 {
            self.check_live()?;
            let existing = memory.get_summary(key).await?;
            let base = existing.as_ref().map_or(0, |s| s.covered_until_msg_id);
            let pending = conv
                .messages_after(key, base, threshold.saturating_add(16))
                .await?;
            let Some(first) = pending.first().filter(|_| pending.len() >= threshold) else {
                break;
            };
            let previous = existing.as_ref().map_or("", |s| s.summary_text.as_str());
            let (covered_until_msg_id, summary_text) =
                self.next_prefix(base, previous, first, &pending).await?;
            let _commit = self.commit_gate.lock().await;
            self.check_live()?;
            memory
                .upsert_summary(&ConversationSummary {
                    conversation_key: key.clone(),
                    summary_text,
                    covered_until_msg_id,
                    updated_unix: self.params.updated_unix,
                })
                .await?;
            if let Some(state) = self.state {
                state.cache()?.remove(key);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::InMemoryRepos;
    use aster_forge_logging::test_support::CapturedLogs;
    use solen_core::ports::{BoxFuture, LlmResponse, TokenUsage};

    #[derive(Default)]
    struct Fixture {
        repo: Arc<InMemoryRepos>,
        gate: CommitGate<()>,
        epochs: Mutex<BTreeMap<ConversationKey, u64>>,
        folds: Mutex<SummaryFoldCache>,
        prompts: Mutex<Vec<String>>,
        outputs: BTreeMap<usize, String>,
    }

    impl LlmProviderPort for Fixture {
        fn provider_id(&self) -> &'static str {
            "test"
        }
        fn has_model_alias(&self, alias: &str) -> bool {
            alias == "fast"
        }
        fn complete<'a>(
            &'a self,
            req: &'a LlmRequest,
        ) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
            Box::pin(async move {
                assert_eq!(req.model_alias, "fast");
                assert_eq!(req.max_output_tokens, Some(64));
                assert!(request_tokens(req) <= 256);
                let Some(ContentBlock::Text { text }) =
                    req.messages.first().and_then(|m| m.blocks.first())
                else {
                    panic!("missing prompt")
                };
                let mut prompts = self.prompts.lock().expect("prompts");
                prompts.push(text.clone());
                let text = self
                    .outputs
                    .get(&prompts.len())
                    .cloned()
                    .unwrap_or_else(|| "carry".into());
                if text == "fail" {
                    return Err(SolenError::Permanent {
                        component: "fixture",
                        detail: "private-detail".into(),
                    });
                }
                Ok(LlmResponse {
                    text,
                    model: "mock".into(),
                    provider_id: "test".into(),
                    tool_calls: vec![],
                    usage: TokenUsage::default(),
                })
            })
        }
    }

    fn key(i: usize) -> ConversationKey {
        ConversationKey::parse(format!("local:private-scope-{i}")).expect("key")
    }

    impl Fixture {
        async fn trigger(&self, id: usize) {
            let before = self.calls();
            compact_summary_with_state(
                SummaryCompactionRequest {
                    key: key(id),
                    context_token_budget: 256,
                    fallback_covered_until_id: i64::MAX,
                    trigger_threshold: 1,
                    updated_unix: 1,
                },
                &*self.repo,
                &*self.repo,
                self,
                None,
                &self.gate,
                SummaryFoldContext {
                    epochs: &self.epochs,
                    folds: &self.folds,
                    expected_clear_epoch: 0,
                },
            )
            .await;
            assert!(self.calls().saturating_sub(before) <= 8);
        }
        fn calls(&self) -> usize {
            self.prompts.lock().expect("prompts").len()
        }
        fn checkpoint(&self, id: usize) -> Option<PendingSummaryFold> {
            self.folds
                .lock()
                .expect("cache")
                .entries
                .get(&key(id))
                .map(|e| e.fold.clone())
        }
        async fn summary(&self, id: usize) -> Option<ConversationSummary> {
            self.repo.get_summary(&key(id)).await.expect("summary")
        }
        async fn append(&self, id: usize, role: &str, content: String) -> i64 {
            self.repo
                .append_message(&StoredMessage {
                    id: 0,
                    conversation_key: key(id),
                    platform_msg_id: None,
                    sender_id: "test".into(),
                    sender_name: "test".into(),
                    role: role.into(),
                    content,
                    is_self: false,
                    created_unix: 1,
                })
                .await
                .expect("append")
        }
        async fn old(&self, n: usize) -> String {
            let text = segments("Previous summary", n, "");
            self.repo
                .upsert_summary(&ConversationSummary {
                    conversation_key: key(0),
                    summary_text: text.clone(),
                    covered_until_msg_id: self.append(0, "user", "old".into()).await,
                    updated_unix: 0,
                })
                .await
                .expect("old");
            text
        }
        fn covered(&self, role: &str) -> String {
            self.prompts
                .lock()
                .expect("prompts")
                .iter()
                .filter_map(|s| {
                    s.split_once(&format!("\n{role} (segment "))
                        .and_then(|(_, part)| part.split_once("): "))
                        .map(|(_, text)| text)
                })
                .collect()
        }
    }

    // Independently fill every segment to its exact character boundary, including double-digit ordinals.
    fn segments(role: &str, n: usize, initial: &str) -> String {
        let mut text = String::new();
        for i in 1..=n {
            let carry = if i > 1 { "carry" } else { initial };
            let size = 1024usize.saturating_sub(
                format!("{}{role} (segment {i}): ", prompt(carry))
                    .chars()
                    .count(),
            );
            let marker = format!("中段🧪{i}|");
            text.push_str(&marker);
            text.push_str(&"界".repeat(size.saturating_sub(marker.chars().count())));
        }
        text
    }

    #[tokio::test]
    async fn complete_boundary_and_middle_sentinels_survive_yields_and_restart() {
        for n in [8usize, 16, 35] {
            let mut f = Fixture::default();
            let text = segments("user", n, "");
            let id = f.append(0, "user", text.clone()).await;
            if n > 16 {
                f.trigger(0).await;
                assert_eq!(f.calls(), 8);
                assert!(f.summary(0).await.is_none());
                f = Fixture {
                    repo: f.repo,
                    ..Fixture::default()
                };
            }
            for turn in 1..=n.div_ceil(8) {
                f.trigger(0).await;
                assert_eq!(f.calls(), n.min(turn.saturating_mul(8)));
                if f.calls() < n {
                    assert!(f.summary(0).await.is_none());
                    assert!(matches!(
                        f.checkpoint(0),
                        Some(PendingSummaryFold::Message { .. })
                    ));
                }
            }
            assert_eq!(f.covered("user"), text);
            assert_eq!(f.summary(0).await.expect("done").covered_until_msg_id, id);
            assert!(f.checkpoint(0).is_none());
        }
    }

    #[tokio::test]
    async fn previous_summary_then_long_message_resume_exclusively_at_same_watermark() {
        for n in [8, 16] {
            let f = Fixture::default();
            let old = f.old(n).await;
            let text = segments("user", 16, "carry");
            let id = f.append(0, "user", text.clone()).await;
            let logs = CapturedLogs::new();
            logs.capture_future(async {
                if n == 16 {
                    f.trigger(0).await;
                    assert!(matches!(
                        f.checkpoint(0),
                        Some(PendingSummaryFold::ExistingSummary(_))
                    ));
                }
                f.trigger(0).await;
                assert!(matches!(
                    f.checkpoint(0),
                    Some(PendingSummaryFold::ReadyForPending { .. })
                ));
                f.trigger(0).await;
                assert!(matches!(
                    f.checkpoint(0),
                    Some(PendingSummaryFold::Message { .. })
                ));
                assert_eq!(f.summary(0).await.expect("unchanged").summary_text, old);
                f.trigger(0).await;
            })
            .await;
            assert_eq!(
                logs.events()
                    .iter()
                    .filter(|e| e.field("stage") == Some("oversized_existing_summary"))
                    .count(),
                1
            );
            assert!(!logs.text().contains("private-scope"));
            assert!(!logs.text().contains("中段"));
            assert_eq!(f.covered("Previous summary"), old);
            assert_eq!(f.covered("user"), text);
            assert_eq!(f.summary(0).await.expect("done").covered_until_msg_id, id);
            assert!(f.checkpoint(0).is_none());
        }
    }

    #[tokio::test]
    async fn last_call_recompression_keeps_completed_message_or_ready_summary() {
        for old in [false, true] {
            let f = Fixture {
                outputs: BTreeMap::from([(7, "x".repeat(344)), (8, "reduced".into())]),
                ..Fixture::default()
            };
            let text = if old {
                f.old(7).await;
                "next".into()
            } else {
                segments("user", 7, "")
            };
            let id = f.append(0, "user", text).await;
            f.trigger(0).await;
            assert_eq!(f.calls(), 8);
            if old {
                assert!(
                    matches!(f.checkpoint(0),Some(PendingSummaryFold::ReadyForPending {carry_summary}) if carry_summary=="reduced")
                );
                assert_eq!(f.summary(0).await.expect("old").covered_until_msg_id, 1);
                f.trigger(0).await;
                assert_eq!(f.calls(), 9);
                assert!(
                    f.prompts
                        .lock()
                        .expect("logs")
                        .last()
                        .is_some_and(|p| p.contains("reduced") && p.contains("user: next"))
                );
            } else {
                assert_eq!(f.summary(0).await.expect("done").summary_text, "reduced");
            }
            assert_eq!(f.summary(0).await.expect("done").covered_until_msg_id, id);
            assert!(f.checkpoint(0).is_none());
        }
    }

    #[tokio::test]
    async fn failed_or_oversized_carry_cannot_skip_the_first_message() {
        for (outputs, calls) in [
            (vec![(3, "fail".into())], 3),
            (vec![(1, "x".repeat(2048))], 1),
            (vec![(1, "x".repeat(350)), (2, "y".repeat(350))], 2),
            (vec![(8, "x".repeat(350))], 8),
            (vec![(1, "  ".into())], 1),
        ] {
            let f = Fixture {
                outputs: outputs.into_iter().collect(),
                ..Fixture::default()
            };
            f.append(0, "user", segments("user", 8, "")).await;
            f.append(0, "user", "next".into()).await;
            let logs = CapturedLogs::new();
            logs.capture_future(f.trigger(0)).await;
            assert_eq!(f.calls(), calls);
            assert!(f.summary(0).await.is_none() && f.checkpoint(0).is_none());
            assert!(!logs.text().contains("private-"));
        }
    }

    #[tokio::test]
    async fn growing_carry_resizes_each_segment_and_impossible_header_stops() {
        let f = Fixture {
            outputs: BTreeMap::from([(1, "c".repeat(340)), (2, "cc".into())]),
            ..Fixture::default()
        };
        let text = "🧪".repeat(2400);
        f.append(0, "user", text.clone()).await;
        f.trigger(0).await;
        assert_eq!(f.covered("user"), text);
        assert!(f.summary(0).await.is_some());
        let calls = f.calls();
        f.append(1, &"r".repeat(1024), "x".into()).await;
        let logs = CapturedLogs::new();
        logs.capture_future(f.trigger(1)).await;
        assert_eq!(f.calls(), calls);
        assert!(
            logs.events()
                .iter()
                .any(|e| e.field("stage") == Some("summary_budget_insufficient"))
        );
        assert!(f.summary(1).await.is_none());
    }

    #[test]
    fn stale_epochs_cursors_and_message_ids_discard_the_checkpoint() {
        let mut cache = SummaryFoldCache::default();
        for (epoch, base, first) in [(2, 3, 4), (1, 4, 4), (1, 3, 5)] {
            cache.save(
                &key(0),
                1,
                3,
                PendingSummaryFold::Message {
                    message_id: 4,
                    progress: Progress::default(),
                },
            );
            assert!(cache.resume(&key(0), epoch, base, first).is_none());
            assert!(!cache.contains(&key(0)));
        }
    }

    #[tokio::test]
    async fn stale_job_without_cancellation_cannot_resume_or_replace_newer_progress() {
        let f = Fixture::default();
        f.append(0, "user", segments("user", 9, "")).await;
        f.epochs.lock().expect("epochs").insert(key(0), 1);
        f.folds.lock().expect("cache").save(
            &key(0),
            1,
            0,
            PendingSummaryFold::ReadyForPending {
                carry_summary: "new".into(),
            },
        );
        f.trigger(0).await;
        assert_eq!(f.calls(), 0);
        assert!(f.summary(0).await.is_none());
        assert!(
            matches!(f.checkpoint(0), Some(PendingSummaryFold::ReadyForPending { carry_summary }) if carry_summary == "new")
        );
    }

    #[tokio::test]
    async fn last_call_recompression_also_commits_normal_prefix() {
        let f = Fixture {
            outputs: BTreeMap::from([(7, "x".repeat(344)), (8, "reduced".into())]),
            ..Fixture::default()
        };
        for _ in 0..7 {
            f.append(0, "user", "界".repeat(600)).await;
        }
        f.trigger(0).await;
        let saved = f.summary(0).await.expect("saved");
        assert_eq!(saved.covered_until_msg_id, 7);
        assert_eq!(saved.summary_text, "reduced");
        assert_eq!(f.calls(), 8);
    }

    #[tokio::test]
    async fn eviction_discards_only_the_least_recently_used_progress_and_restarts_from_storage() {
        let f = Fixture::default();
        let text = segments("user", 9, "");
        f.folds.lock().expect("cache").save(
            &key(2),
            0,
            0,
            PendingSummaryFold::ReadyForPending {
                carry_summary: "ok".into(),
            },
        );
        let id = f.append(1, "user", text.clone()).await;
        f.trigger(1).await;
        let logs = CapturedLogs::new();
        logs.capture(|| {
            let mut cache = f.folds.lock().expect("cache");
            for i in 3..=256 {
                cache.save(
                    &key(i),
                    0,
                    0,
                    PendingSummaryFold::ReadyForPending {
                        carry_summary: "ok".into(),
                    },
                );
            }
            assert!(cache.resume(&key(2), 0, 0, 1).is_some());
            cache.save(
                &key(257),
                0,
                0,
                PendingSummaryFold::ReadyForPending {
                    carry_summary: "ok".into(),
                },
            );
            assert_eq!(cache.entries.len(), 256);
            assert!(!cache.entries.contains_key(&key(1)));
            assert!(cache.entries.contains_key(&key(2)));
        });
        let events = logs.events();
        assert_eq!(events.len(), 1);
        let warning = events.first().expect("warning");
        assert_eq!(warning.level, aster_forge_logging::Level::Warn);
        assert_eq!(warning.field("max_entries"), Some("256"));
        assert_eq!(
            warning.field("scope"),
            Some(redact_text_shape(key(1).as_str()).as_str())
        );
        assert_eq!(warning.field("stage"), Some("summary_fold_cache_evicted"));
        assert!(!logs.text().contains("private-"));
        assert!(f.summary(1).await.is_none());
        f.prompts.lock().expect("prompts").clear();
        f.trigger(1).await;
        f.trigger(1).await;
        assert_eq!(f.covered("user"), text);
        assert_eq!(f.summary(1).await.expect("done").covered_until_msg_id, id);
    }
}

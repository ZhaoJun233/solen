//! Serialize one trigger through its complete batch, including backoff and format changes.
use super::{
    QqOfficialChannel, denied, failed,
    passive_seq::{PassiveTriggerSlot, TriggerSendState},
    protocol::{self, Failure, Response},
    stopped,
};
use crate::{cancelled, split_markdown_safe};
use serde_json::{Value, json};
use solen_core::{
    channel::ChannelKind,
    content::ContentBlock,
    error::SolenError,
    ports::{
        BoxFuture, CancelTokenPort, ChannelOutboundPort, DeliveryStatus,
        OutboundDeliveryReceipt as Receipt, OutboundMessage,
    },
};
use std::time::Duration;
use url::Url;

pub(super) enum Outcome {
    Accepted(Option<String>),
    Refresh,
    Backoff,
    Unknown,
    Format,
    Exhausted,
    Rejected(&'static str),
}
impl Response {
    pub(super) fn classify(&self) -> Outcome {
        let code = self.code();
        if (200..300).contains(&self.status) {
            if code != Some(0) {
                return Outcome::Unknown;
            }
            return match self.body.get("id") {
                Some(Value::String(id)) if protocol::opaque(id) => {
                    Outcome::Accepted(Some(id.clone()))
                }
                None if self.status == 202 && (self.body.is_object() || self.body.is_null()) => {
                    Outcome::Accepted(None)
                }
                _ => Outcome::Unknown,
            };
        }
        if self.status == 401
            || self.status == 400
                && code == Some(11244)
                && self.body.get("code").and_then(Value::as_i64) == Some(11244)
        {
            return Outcome::Refresh;
        }
        if !(400..500).contains(&self.status) {
            return Outcome::Unknown;
        }
        match code {
            Some(40_054_005) => Outcome::Rejected("duplicate_msg_seq"),
            Some(40_054_007 | 40_054_018) => Outcome::Rejected("message_too_long"),
            Some(40_054_010 | 304_003) => Outcome::Rejected("link_rejected"),
            Some(40_034_128) => Outcome::Exhausted,
            Some(40_034_100) => Outcome::Rejected("proactive_rate_limit"),
            Some(304_036 | 40_034_127) => Outcome::Format,
            Some(11_253 | 304_004 | 304_064 | 40_034_105) => Outcome::Rejected("message_rejected"),
            Some(_) if self.status == 429 => Outcome::Backoff,
            _ => Outcome::Rejected("message_rejected"),
        }
    }
}
fn permanent(reason: &'static str) -> SolenError {
    SolenError::Permanent {
        component: "qq_official",
        detail: reason.into(),
    }
}
fn strip(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let mut result = String::new();
    let mut pos = 0;
    while let Some(start) = lower.get(pos..).and_then(|s| {
        s.match_indices("http").find_map(|(i, _)| {
            let suffix = s.get(i..)?;
            (suffix.starts_with("http://") || suffix.starts_with("https://"))
                .then(|| pos.saturating_add(i))
        })
    }) {
        result.push_str(text.get(pos..start).unwrap_or_default());
        result.push_str("[link omitted]");
        pos = text
            .get(start..)
            .and_then(|s| s.find(char::is_whitespace))
            .map_or(text.len(), |n| start.saturating_add(n));
    }
    result.push_str(text.get(pos..).unwrap_or_default());
    result
}
// The shared splitter has already balanced each fence. Keep its closer intact.
fn truncate(chunk: &str, limit: usize) -> String {
    let (head, tail) = chunk
        .rsplit_once('\n')
        .filter(|(_, s)| {
            s.len() >= 3 && (s.bytes().all(|c| c == b'`') || s.bytes().all(|c| c == b'~'))
        })
        .map_or((chunk, String::new()), |(h, t)| (h, format!("\n{t}")));
    let prefix: String = head
        .chars()
        .take(limit.saturating_sub(tail.len()).saturating_sub(1))
        .collect();
    format!("{prefix}…{tail}")
}
struct Batch<'a> {
    channel: &'a QqOfficialChannel,
    slot: &'a PassiveTriggerSlot,
    url: Url,
    cancel: Option<&'a dyn CancelTokenPort>,
}
impl Batch<'_> {
    fn check(&self) -> Result<(), SolenError> {
        self.slot.check(self.channel.now(), self.cancel)
    }
    async fn attempt(&self, body: &Value) -> Result<Outcome, SolenError> {
        let mut refreshed = false;
        let mut connected_retry = false;
        let mut waits = 0_u8;
        loop {
            self.check()?;
            let token = tokio::select! {biased;()=cancelled(self.cancel)=>return Err(stopped()),t=self.channel.token()=>t?};
            self.check()?;
            let gate = || self.check();
            let revoked = self.slot.revoked_token();
            let result = tokio::select! {biased;()=cancelled(self.cancel)=>return Ok(Outcome::Unknown),v=self.channel.http_guarded(&self.url,body,Some(&token.value),Some(&gate),Some(revoked))=>v};
            let response = match result {
                Err(Failure::Denied(err)) => return Err(err),
                Err(Failure::Revoked | Failure::Unknown) => return Ok(Outcome::Unknown),
                Err(Failure::Connect) if !connected_retry => {
                    connected_retry = true;
                    continue;
                }
                Err(Failure::Connect) => return Err(failed()),
                Ok(r) => r,
            };
            match response.classify() {
                Outcome::Refresh if !refreshed => {
                    self.channel.tokens.invalidate_generation(token.generation);
                    refreshed = true;
                }
                Outcome::Backoff if waits < 2 => {
                    waits = waits.saturating_add(1);
                    tokio::select! {biased;()=cancelled(self.cancel)=>return Err(stopped()),()=tokio::time::sleep(Duration::from_secs(response.delay))=>{}}
                }
                Outcome::Backoff | Outcome::Refresh => return Err(permanent("retry_limit")),
                other @ (Outcome::Accepted(_)
                | Outcome::Unknown
                | Outcome::Format
                | Outcome::Exhausted
                | Outcome::Rejected(_)) => return Ok(other),
            }
        }
    }
    async fn send(
        &self,
        id: &str,
        text: &str,
        state: &mut TriggerSendState,
        receipt: &mut Receipt,
    ) -> Result<(), SolenError> {
        let limit = self.channel.config.max_outbound_chars;
        let mut markdown = self.channel.config.enable_markdown;
        let mut chunks = split_markdown_safe(text, limit).into_iter().peekable();
        if chunks.peek().is_none() {
            return Err(denied("empty_message"));
        }
        while let Some(chunk) = chunks.next() {
            loop {
                self.check()?;
                let last = state.remaining()? == 1;
                let shortened = last && chunks.peek().is_some();
                let content = if shortened {
                    truncate(&chunk, limit)
                } else {
                    chunk.clone()
                };
                let seq = state.issue()?;
                let use_md = markdown && !last;
                let body = if use_md {
                    json!({"msg_id":id,"msg_seq":seq,"msg_type":2,"markdown":{"content":content}})
                } else {
                    json!({"msg_id":id,"msg_seq":seq,"msg_type":0,"content":content})
                };
                match self.attempt(&body).await? {
                    Outcome::Accepted(mid) => {
                        if let Some(mid) = mid {
                            receipt
                                .primary_message_id
                                .get_or_insert_with(|| mid.clone());
                            receipt.message_ids.push(mid);
                        }
                        receipt.delivered_text.push_str(&content);
                        if shortened {
                            return Ok(());
                        }
                        break;
                    }
                    Outcome::Format if use_md => markdown = false,
                    Outcome::Exhausted => {
                        state.exhaust();
                        return Err(permanent("passive_quota_exhausted"));
                    }
                    Outcome::Rejected(reason) => return Err(permanent(reason)),
                    Outcome::Unknown => {
                        receipt.status = DeliveryStatus::Uncertain;
                        return Ok(());
                    }
                    Outcome::Refresh | Outcome::Backoff | Outcome::Format => {
                        return Err(permanent("message_rejected"));
                    }
                }
            }
        }
        Ok(())
    }
}
impl QqOfficialChannel {
    async fn deliver(
        &self,
        msg: &OutboundMessage,
        cancel: Option<&dyn CancelTokenPort>,
    ) -> Result<Receipt, SolenError> {
        let id = msg
            .reply_to_message_id
            .as_deref()
            .ok_or_else(|| denied("official_proactive_send_forbidden"))?;
        let key = msg.conversation_key.as_str();
        let url = protocol::target(&self.api, key)?;
        let slot = self.tracker.slot(&self.key(key, id))?;
        let batch = Batch {
            channel: self,
            slot: &slot,
            url,
            cancel,
        };
        let mut state = tokio::select! {biased;()=cancelled(cancel)=>return Err(stopped()),s=slot.send.lock()=>s};
        batch.check()?;
        let text = msg
            .blocks
            .iter()
            .filter_map(|b| {
                if let ContentBlock::Text { text } = b {
                    Some(text.as_str())
                } else {
                    None
                }
            })
            .collect::<String>();
        let text = if self.config.strip_links {
            strip(&text)
        } else {
            text
        };
        let mut receipt = Receipt {
            status: DeliveryStatus::Delivered,
            primary_message_id: None,
            message_ids: vec![],
            delivered_text: String::new(),
        };
        if let Err(err) = batch.send(id, &text, &mut state, &mut receipt).await {
            if receipt.delivered_text.is_empty() {
                return Err(err);
            }
            receipt.status = DeliveryStatus::PartialDelivered;
        }
        Ok(receipt)
    }
}
impl ChannelOutboundPort for QqOfficialChannel {
    fn channel_kind(&self) -> ChannelKind {
        ChannelKind::QqOfficial
    }
    fn send_with_receipt<'a>(
        &'a self,
        msg: &'a OutboundMessage,
        cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<Receipt, SolenError>> {
        Box::pin(self.deliver(msg, cancel))
    }
    fn send<'a>(
        &'a self,
        msg: &'a OutboundMessage,
    ) -> BoxFuture<'a, Result<Option<String>, SolenError>> {
        Box::pin(async move {
            let r = self.deliver(msg, None).await?;
            if r.status != DeliveryStatus::Delivered {
                return Err(permanent("incomplete_delivery"));
            }
            Ok(r.primary_message_id)
        })
    }
}

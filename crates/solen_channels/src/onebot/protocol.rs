//! Pure `OneBot` v11 protocol parsing (array segments, CQ-code strings, meta events, API echoes)
//! and outbound payload encoding. Zero network or filesystem IO.

mod events;

use serde_json::{Value, json};
use solen_core::channel::ConversationKey;
use solen_core::error::SolenError;
use solen_core::policy::ChatVisibility;

use super::envelope::{EnvelopeError, classify_response, echo_token};

/// Normalized `OneBot` v11 message segment extracted from either array or CQ-code payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OneBotSegment {
    /// Plain UTF-8 text segment.
    Text(String),
    /// `@` mention segment (`qq` may be numeric string or `"all"`).
    At {
        /// Mentioned user identifier.
        qq: String,
    },
    /// Reply / quote segment referencing an earlier message ID.
    Reply {
        /// Referenced platform message identifier.
        message_id: String,
    },
    /// Remote image segment awaiting SSRF-guarded bounded fetch.
    Image {
        /// Candidate HTTP(S) image URL.
        url: String,
    },
    /// Non-target media segment (`record`, `video`, `file`, `forward`, etc.) safely degraded.
    Unsupported {
        /// Segment type name (never triggers ASR/TTS or media downloads).
        kind: String,
    },
}

/// Target scope of an inbound `OneBot` v11 message event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OneBotMessageScope {
    /// Group chat identified by numeric/string `group_id`.
    Group {
        /// Group identifier.
        group_id: String,
    },
    /// Direct private message.
    Private,
}

/// Parsed `OneBot` v11 inbound message event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OneBotMessageEvent {
    /// Bot's own platform ID reported by the `OneBot` server.
    pub self_id: String,
    /// Platform-native message identifier.
    pub message_id: String,
    /// Group vs private scope.
    pub scope: OneBotMessageScope,
    /// Sender platform user ID.
    pub user_id: String,
    /// Sender display label (group card -> nickname -> `user_id`).
    pub sender_name: String,
    /// Ordered parsed segments.
    pub segments: Vec<OneBotSegment>,
}

impl OneBotMessageEvent {
    /// Builds the canonical private-domain [`ConversationKey`] (`group:<id>` or `dm:<id>`).
    ///
    /// # Errors
    /// Returns [`SolenError::Permanent`] if the resulting key fails `ConversationKey` invariants.
    pub fn conversation_key(&self) -> Result<ConversationKey, SolenError> {
        let raw = match &self.scope {
            OneBotMessageScope::Group { group_id } => format!("group:{group_id}"),
            OneBotMessageScope::Private => format!("dm:{}", self.user_id),
        };
        ConversationKey::parse(raw).map_err(|err| SolenError::Permanent {
            component: "channels",
            detail: format!("invalid onebot conversation key: {err}"),
        })
    }

    /// Maps the `OneBot` scope into Solen's [`ChatVisibility`].
    #[must_use]
    pub const fn visibility(&self) -> ChatVisibility {
        match self.scope {
            OneBotMessageScope::Group { .. } => ChatVisibility::Group,
            OneBotMessageScope::Private => ChatVisibility::Direct,
        }
    }

    /// Returns `true` when this message originated from the Bot itself (`self_id` loop guard).
    #[must_use]
    pub fn is_self_echo(&self, configured_self_id: Option<&str>) -> bool {
        if !self.self_id.is_empty() && self.user_id == self.self_id {
            return true;
        }
        configured_self_id
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .is_some_and(|id| id == self.user_id)
    }

    /// Returns `true` when this message is a private DM or explicitly `@` mentions the Bot.
    #[must_use]
    pub fn mentions_bot(&self, configured_self_id: Option<&str>) -> bool {
        if matches!(self.scope, OneBotMessageScope::Private) {
            return true;
        }
        let target_self = if self.self_id.is_empty() {
            configured_self_id.map(str::trim).unwrap_or_default()
        } else {
            self.self_id.as_str()
        };
        if target_self.is_empty() {
            return false;
        }
        self.segments
            .iter()
            .any(|seg| matches!(seg, OneBotSegment::At { qq } if qq == target_self))
    }

    /// Builds a deterministic idempotency key (`onebot:msg:<message_id>`) for two-layer dedup.
    #[must_use]
    pub fn event_id(&self) -> String {
        format!("onebot:msg:{}", self.message_id)
    }
}

/// Parsed `OneBot` v11 heartbeat or lifecycle meta event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OneBotMetaEvent {
    /// Bot `self_id` if present.
    pub self_id: Option<String>,
    /// Meta sub-type (`heartbeat`, `lifecycle`, etc.).
    pub sub_type: String,
    /// Optional heartbeat interval in milliseconds.
    pub interval_ms: Option<u64>,
    /// Reported online status (`None` if omitted).
    pub online: Option<bool>,
}

/// Parsed `OneBot` v11 API call response correlated via `echo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OneBotApiResponse {
    /// Correlation token echoed back by the `OneBot` server.
    pub echo: String,
    /// Response status for a synchronous success.
    pub status: String,
    /// Numeric return code (`0` indicates success).
    pub retcode: i64,
    /// Response `data` JSON payload.
    pub data: Value,
}

/// Top-level classification of an inbound `OneBot` v11 JSON frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OneBotFrame {
    /// Inbound user/group message event.
    Message(OneBotMessageEvent),
    /// Valid heartbeat or lifecycle meta event.
    Meta(OneBotMetaEvent),
    /// Correlated response whose envelope passed Fail-Closed validation.
    ApiResponse(OneBotApiResponse),
    /// A valid failure or asynchronous acceptance proves liveness without returning a result.
    ApiFailure {
        /// Correlation token recovered from `echo` so the waiting caller fails immediately.
        echo: String,
        /// Safe validation detail (never contains raw payloads or secrets).
        detail: String,
    },
    /// A malformed or contradictory response fails its caller without renewing liveness.
    InvalidApiResponse {
        /// Correlation token recovered from `echo` so the waiting caller fails immediately.
        echo: String,
        /// Safe validation detail (never contains raw payloads or secrets).
        detail: String,
    },
    /// Structurally valid non-message protocol frame (`notice`, `request`, etc.).
    NonMessage,
    /// Malformed JSON, wrong shape, or invalid message/envelope frame.
    Malformed,
}

pub(super) enum ParsedOneBotFrame {
    Message(OneBotMessageEvent),
    Meta(OneBotMetaEvent),
    ApiResponse(OneBotApiResponse),
    ApiFailure { echo: String, detail: String },
    ApiAsync { echo: String, detail: String },
    InvalidApiResponse { echo: String, detail: String },
    NonMessage,
    Malformed,
}

/// Parses an inbound `OneBot` v11 `WebSocket` JSON frame without panicking.
#[must_use]
pub fn parse_onebot_frame(raw: &str) -> OneBotFrame {
    use ParsedOneBotFrame as Parsed;
    match parse_onebot_frame_classified(raw) {
        Parsed::Message(event) => OneBotFrame::Message(event),
        Parsed::Meta(meta) => OneBotFrame::Meta(meta),
        Parsed::ApiResponse(response) => OneBotFrame::ApiResponse(response),
        Parsed::ApiFailure { echo, detail } | Parsed::ApiAsync { echo, detail } => {
            OneBotFrame::ApiFailure { echo, detail }
        }
        Parsed::InvalidApiResponse { echo, detail } => {
            OneBotFrame::InvalidApiResponse { echo, detail }
        }
        Parsed::NonMessage => OneBotFrame::NonMessage,
        Parsed::Malformed => OneBotFrame::Malformed,
    }
}

pub(super) fn parse_onebot_frame_classified(raw: &str) -> ParsedOneBotFrame {
    use ParsedOneBotFrame as Frame;
    let Ok(value) = serde_json::from_str::<Value>(raw) else {
        return Frame::Malformed;
    };
    let Some(obj) = value.as_object() else {
        return Frame::Malformed;
    };

    if let Some(value) = obj.get("post_type") {
        let Some(post_type) = value.as_str() else {
            return Frame::Malformed;
        };
        if !events::valid_common(obj) {
            return Frame::Malformed;
        }
        return match post_type {
            "meta_event" => parse_meta_event(obj),
            "message" => parse_message_event(obj).map_or(Frame::Malformed, Frame::Message),
            "notice" if events::notice(obj) => Frame::NonMessage,
            "request" if events::request(obj) => Frame::NonMessage,
            _ => Frame::Malformed,
        };
    }

    let Some(echo) = obj.get("echo").and_then(echo_token) else {
        return Frame::Malformed;
    };
    match classify_response(obj, &echo) {
        Ok(response) => Frame::ApiResponse(response),
        Err(err @ EnvelopeError::Failure(_)) => Frame::ApiFailure {
            echo,
            detail: err.detail("ws"),
        },
        Err(err @ EnvelopeError::AsyncAccepted) => Frame::ApiAsync {
            echo,
            detail: err.detail("ws"),
        },
        Err(err @ EnvelopeError::Invalid(_)) => Frame::InvalidApiResponse {
            echo,
            detail: err.detail("ws"),
        },
    }
}

fn parse_meta_event(obj: &serde_json::Map<String, Value>) -> ParsedOneBotFrame {
    use ParsedOneBotFrame::{Malformed, Meta};
    let Some(self_id) = obj.get("self_id").and_then(events::id) else {
        return Malformed;
    };
    let interval_ms = match obj.get("interval") {
        Some(value) => match events::nonnegative_i64(value) {
            Some(ms) if ms > 0 => Some(ms),
            _ => return Malformed,
        },
        None => None,
    };
    let online = match obj.get("status") {
        Some(Value::Object(status)) => match (status.get("online"), status.get("good")) {
            (Some(Value::Bool(online)), None | Some(Value::Bool(_))) => Some(*online),
            (None, Some(Value::Bool(good))) => Some(*good),
            _ => return Malformed,
        },
        Some(_) => return Malformed,
        None => None,
    };
    let sub_type = match obj.get("meta_event_type").and_then(Value::as_str) {
        Some("heartbeat")
            if !obj.contains_key("sub_type") && interval_ms.is_some() && online.is_some() =>
        {
            "heartbeat"
        }
        // OneBot v11 reserves enable and disable for HTTP POST event delivery.
        Some("lifecycle")
            if interval_ms.is_none()
                && online.is_none()
                && obj.get("sub_type").and_then(Value::as_str) == Some("connect") =>
        {
            "lifecycle"
        }
        _ => return Malformed,
    };
    Meta(OneBotMetaEvent {
        self_id: Some(self_id),
        sub_type: sub_type.to_owned(),
        interval_ms,
        online,
    })
}

fn parse_message_event(obj: &serde_json::Map<String, Value>) -> Option<OneBotMessageEvent> {
    let message_type = obj.get("message_type").and_then(Value::as_str)?;
    if !events::valid_message(obj, message_type) {
        return None;
    }
    let scope = match message_type {
        "group" => OneBotMessageScope::Group {
            group_id: events::id(obj.get("group_id")?)?,
        },
        "private" => OneBotMessageScope::Private,
        _ => return None,
    };
    let user_id = events::id(obj.get("user_id")?)?;
    let message_id = json_scalar_to_string(obj.get("message_id")?)?;
    // Common validation permits int64 recall IDs. Message events declare only int32.
    message_id.parse::<i32>().ok()?;
    let self_id = events::id(obj.get("self_id")?)?;
    let sender_name = match obj.get("sender") {
        Some(value) => {
            let sender = value.as_object()?;
            let card = optional_text(sender, "card")?;
            let nickname = optional_text(sender, "nickname")?;
            [card, nickname]
                .into_iter()
                .map(str::trim)
                .find(|s| !s.is_empty())
        }
        None => None,
    }
    .unwrap_or(&user_id)
    .to_owned();

    let segments = message_segments(obj)?;
    Some(OneBotMessageEvent {
        self_id,
        message_id,
        scope,
        user_id,
        sender_name,
        segments,
    })
}

pub(super) fn message_segments(obj: &serde_json::Map<String, Value>) -> Option<Vec<OneBotSegment>> {
    let raw = optional_text(obj, "raw_message")?;
    if obj.contains_key("raw_message") && raw.trim().is_empty() {
        return None;
    }
    let segments = match obj.get("message") {
        Some(Value::Array(items)) => parse_array_segments(items)?,
        Some(Value::String(cq_text)) => checked_cq_string(cq_text)?,
        Some(_) => return None,
        None => checked_cq_string(raw)?,
    };
    segments
        .iter()
        .any(|s| !matches!(s, OneBotSegment::Text(text) if text.trim().is_empty()))
        .then_some(segments)
}

fn optional_text<'a>(obj: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key).map_or(Some(""), Value::as_str)
}

/// Parses an `OneBot` v11 message value (`Value::Array` or `Value::String`) into segments.
#[must_use]
pub fn parse_message_value(value: &Value) -> Vec<OneBotSegment> {
    match value {
        Value::Array(items) => parse_array_segments(items).unwrap_or_default(),
        Value::String(raw) => parse_cq_string(raw),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::Object(_) => Vec::new(),
    }
}

fn parse_array_segments(items: &[Value]) -> Option<Vec<OneBotSegment>> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let kind = item.get("type")?.as_str()?;
        if kind.is_empty() || kind.chars().any(char::is_whitespace) {
            return None;
        }
        let data = item.get("data")?.as_object()?;
        match kind {
            "text" => {
                data.get("text")?.as_str()?;
            }
            "image" => {
                optional_text(data, "url")?;
                optional_text(data, "file")?;
            }
            _ => {}
        }
        out.push(classify_segment(kind, |field| {
            data.get(field).and_then(json_scalar_to_string)
        })?);
    }
    Some(out)
}

/// Parses a CQ-code formatted `OneBot` v11 message string safely without string slicing panics.
#[must_use]
pub fn parse_cq_string(input: &str) -> Vec<OneBotSegment> {
    checked_cq_string(input).unwrap_or_default()
}

fn checked_cq_string(input: &str) -> Option<Vec<OneBotSegment>> {
    let mut segments = Vec::new();
    let mut text_buf = String::new();
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '[' && peek_starts_with_cq(&mut chars) {
            // Consume "CQ:" prefix.
            let _ = chars.next();
            let _ = chars.next();
            let _ = chars.next();

            let mut tag_body = String::new();
            let mut closed = false;
            for next_ch in chars.by_ref() {
                if next_ch == ']' {
                    closed = true;
                    break;
                }
                tag_body.push(next_ch);
            }
            if !closed {
                return None;
            }
            if !text_buf.is_empty() {
                segments.push(OneBotSegment::Text(unescape_cq_text(&text_buf)));
                text_buf.clear();
            }
            segments.push(parse_cq_tag_body(&tag_body)?);
        } else {
            text_buf.push(ch);
        }
    }
    if !text_buf.is_empty() {
        segments.push(OneBotSegment::Text(unescape_cq_text(&text_buf)));
    }
    Some(segments)
}

fn peek_starts_with_cq(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> bool {
    let mut clone = chars.clone();
    matches!(
        (clone.next(), clone.next(), clone.next()),
        (Some('C'), Some('Q'), Some(':'))
    )
}

fn parse_cq_tag_body(body: &str) -> Option<OneBotSegment> {
    let mut parts = body.split(',');
    let kind = parts.next()?;
    if kind.is_empty() || kind.chars().any(char::is_whitespace) {
        return None;
    }
    let mut params: Vec<(&str, String)> = Vec::new();
    for pair in parts {
        let (key, value) = pair.split_once('=')?;
        if key.trim().is_empty() {
            return None;
        }
        params.push((key, unescape_cq_param(value)));
    }
    classify_segment(kind, |field| {
        params
            .iter()
            .find(|(k, _)| *k == field)
            .map(|(_, v)| v.clone())
    })
}

fn classify_segment<F>(kind: &str, mut get_field: F) -> Option<OneBotSegment>
where
    F: FnMut(&str) -> Option<String>,
{
    match kind {
        "text" => {
            let text = get_field("text").unwrap_or_default();
            if text.is_empty() {
                None
            } else {
                Some(OneBotSegment::Text(text))
            }
        }
        "at" => {
            let qq = get_field("qq")?;
            (qq == "all" || events::positive_id(&qq)).then_some(OneBotSegment::At { qq })
        }
        "reply" => {
            let message_id = get_field("id")?;
            events::message_id(&message_id).then_some(OneBotSegment::Reply { message_id })
        }
        "image" => {
            let candidate = get_field("url")
                .filter(|u| !u.trim().is_empty())
                .or_else(|| get_field("file").filter(|u| !u.trim().is_empty()))?;
            Some(OneBotSegment::Image {
                url: candidate.trim().to_owned(),
            })
        }
        other => Some(OneBotSegment::Unsupported {
            kind: other.to_owned(),
        }),
    }
}

/// Converts a non-target `OneBot` segment type into a concise safe placeholder (never ASR/TTS).
#[must_use]
pub fn unsupported_segment_placeholder(kind: &str) -> &'static str {
    match kind {
        "record" | "voice" => "[voice message omitted]",
        "video" => "[video omitted]",
        "file" => "[file omitted]",
        "forward" => "[forwarded messages omitted]",
        "face" | "mface" => "[sticker]",
        _ => "[unsupported attachment omitted]",
    }
}

/// Builds a bounded plain-text preview from `get_msg` response segments for `ContentBlock::QuoteRef`.
#[must_use]
pub fn extract_quote_preview(segments: &[OneBotSegment], max_chars: usize) -> Option<String> {
    let mut parts = Vec::new();
    for seg in segments {
        match seg {
            OneBotSegment::Text(text) => {
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    parts.push(trimmed.to_owned());
                }
            }
            OneBotSegment::Image { .. } => parts.push("[image]".to_owned()),
            OneBotSegment::Unsupported { kind } => {
                parts.push(unsupported_segment_placeholder(kind).to_owned());
            }
            OneBotSegment::At { .. } | OneBotSegment::Reply { .. } => {}
        }
    }
    let joined = parts.join(" ");
    let trimmed = joined.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut out = String::new();
    for (idx, ch) in trimmed.chars().enumerate() {
        if idx >= max_chars {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    Some(out)
}

/// Parses a target `(action, id_field, target_id)` from a canonical `OneBot` [`ConversationKey`].
///
/// Strictly rejects `official:` keys and unrecognized prefixes (Fail-Closed).
///
/// # Errors
/// Returns [`SolenError::PolicyDenied`] for `official:` keys or [`SolenError::Permanent`] for unknown formats.
pub fn resolve_outbound_target(
    key: &ConversationKey,
) -> Result<(&'static str, &'static str, i64), SolenError> {
    if key.is_official() {
        return Err(SolenError::PolicyDenied {
            component: "channels",
            reason: "official_domain_forbidden_on_onebot",
        });
    }
    let raw = key.as_str();
    if let Some(id_str) = raw.strip_prefix("group:") {
        let group_id = parse_positive_id(id_str, "group_id")?;
        return Ok(("send_group_msg", "group_id", group_id));
    }
    if let Some(id_str) = raw.strip_prefix("dm:") {
        let user_id = parse_positive_id(id_str, "user_id")?;
        return Ok(("send_private_msg", "user_id", user_id));
    }
    Err(SolenError::Permanent {
        component: "channels",
        detail: "unsupported onebot conversation key prefix (expected group:<id> or dm:<id>)"
            .to_owned(),
    })
}

fn parse_positive_id(raw: &str, label: &str) -> Result<i64, SolenError> {
    raw.trim()
        .parse::<i64>()
        .ok()
        .filter(|id| *id > 0)
        .ok_or_else(|| SolenError::Permanent {
            component: "channels",
            detail: format!("invalid numeric onebot {label}"),
        })
}

/// Encodes an outbound `OneBot` v11 message array with optional leading `reply` segment.
#[must_use]
pub fn encode_outbound_segments(reply_to_message_id: Option<&str>, text: &str) -> Value {
    let mut segs = Vec::with_capacity(2);
    if let Some(reply_id) = reply_to_message_id.map(str::trim).filter(|s| !s.is_empty()) {
        segs.push(json!({
            "type": "reply",
            "data": { "id": reply_id }
        }));
    }
    segs.push(json!({
        "type": "text",
        "data": { "text": text }
    }));
    Value::Array(segs)
}

pub(super) fn json_scalar_to_string(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => None,
    }
}

fn unescape_cq_text(raw: &str) -> String {
    raw.replace("&#91;", "[")
        .replace("&#93;", "]")
        .replace("&amp;", "&")
}

fn unescape_cq_param(raw: &str) -> String {
    raw.replace("&#44;", ",")
        .replace("&#91;", "[")
        .replace("&#93;", "]")
        .replace("&amp;", "&")
}

#[cfg(test)]
mod tests {
    use solen_core::channel::ConversationKey;

    use super::{
        OneBotFrame, OneBotMessageScope, OneBotSegment, extract_quote_preview, parse_cq_string,
        parse_onebot_frame, resolve_outbound_target, unsupported_segment_placeholder,
    };

    #[test]
    fn rejects_mistyped_optional_fields_before_fallback() {
        use serde_json::json;
        let lifecycle = json!({"post_type":"meta_event","meta_event_type":"lifecycle","self_id":10001,"sub_type":"connect"});
        let message = json!({"post_type":"message","message_type":"private","self_id":10000,"user_id":10001,"message_id":1,"raw_message":"fallback"});
        assert!(matches!(
            parse_onebot_frame(&message.to_string()),
            OneBotFrame::Message(_)
        ));
        for (base, fields) in [
            (&lifecycle, json!({"status":false})),
            (&lifecycle, json!({"status":{"good":null}})),
            (&lifecycle, json!({"interval":"5000"})),
            (&message, json!({"self_id":false})),
            (&message, json!({"sender":[]})),
            (
                &message,
                json!({"sender":{"card":false,"nickname":"fallback"}}),
            ),
            (&message, json!({"sender":{"card":"card","nickname":[]}})),
            (&message, json!({"message":null})),
            (&message, json!({"message":"ok","raw_message":false})),
            (&message, json!({"message":[false]})),
            (&message, json!({"message":[{"type":1}]})),
            (&message, json!({"message":[{"type":"text","data":false}]})),
            (
                &message,
                json!({"message":[{"type":"text","data":{"text":1}}]}),
            ),
            (
                &message,
                json!({"message":[{"type":"at","data":{"qq":[]}}]}),
            ),
            (
                &message,
                json!({"message":[{"type":"reply","data":{"id":null}}]}),
            ),
            (
                &message,
                json!({"message":[{"type":"image","data":{"url":[],"file":"fallback"}}]}),
            ),
            (
                &message,
                json!({"message":[{"type":"image","data":{"url":"ok","file":false}}]}),
            ),
        ] {
            let mut frame = base.clone();
            frame
                .as_object_mut()
                .expect("object")
                .extend(fields.as_object().expect("object").clone());
            assert_eq!(
                parse_onebot_frame(&frame.to_string()),
                OneBotFrame::Malformed,
                "{fields}"
            );
        }
    }

    #[test]
    fn parses_array_and_cq_messages_mentions_replies_images_and_self_loop() {
        let array_json = r#"{
            "post_type": "message",
            "message_type": "group",
            "self_id": 10000,
            "group_id": 10001,
            "user_id": 10002,
            "message_id": 5001,
            "sender": {"card": "GroupCard", "nickname": "Nick"},
            "message": [
                {"type": "reply", "data": {"id": "4999"}},
                {"type": "at", "data": {"qq": "10000"}},
                {"type": "text", "data": {"text": " check this "}},
                {"type": "image", "data": {"url": "https://example.com/a.png"}},
                {"type": "record", "data": {"file": "voice.amr"}}
            ]
        }"#;
        let OneBotFrame::Message(evt) = parse_onebot_frame(array_json) else {
            panic!("expected message frame");
        };
        assert_eq!(
            evt.scope,
            OneBotMessageScope::Group {
                group_id: "10001".to_owned()
            }
        );
        assert_eq!(evt.sender_name, "GroupCard");
        assert!(evt.mentions_bot(None));
        assert!(!evt.is_self_echo(None));
        assert_eq!(evt.event_id(), "onebot:msg:5001");
        assert_eq!(evt.conversation_key().expect("key").as_str(), "group:10001");
        assert_eq!(evt.segments.len(), 5);
        assert_eq!(
            unsupported_segment_placeholder("record"),
            "[voice message omitted]"
        );

        // Self-echo event must be flagged.
        let self_json = r#"{
            "post_type": "message",
            "message_type": "group",
            "self_id": 10000,
            "group_id": 10001,
            "user_id": 10000,
            "message_id": 5002,
            "message": "echo"
        }"#;
        let OneBotFrame::Message(self_evt) = parse_onebot_frame(self_json) else {
            panic!("expected self message frame");
        };
        assert!(self_evt.is_self_echo(None));

        // CQ string parsing with escaped characters.
        let cq = parse_cq_string(
            "[CQ:reply,id=42][CQ:at,qq=10000] hi &#91;ok&#93; [CQ:image,url=https://example.com/x.jpg&#44;1] [CQ:video,file=a.mp4]",
        );
        assert!(matches!(
            cq.first(),
            Some(OneBotSegment::Reply { message_id }) if message_id == "42"
        ));
        assert!(matches!(
            cq.get(1),
            Some(OneBotSegment::At { qq }) if qq == "10000"
        ));
        assert!(matches!(
            cq.get(2),
            Some(OneBotSegment::Text(t)) if t.contains("[ok]")
        ));
        assert!(matches!(
            cq.get(3),
            Some(OneBotSegment::Image { url }) if url == "https://example.com/x.jpg,1"
        ));
        assert!(matches!(
            cq.get(5),
            Some(OneBotSegment::Unsupported { kind }) if kind == "video"
        ));
        assert!(extract_quote_preview(&cq, 120).is_some());
    }

    #[test]
    fn safely_classifies_malformed_non_message_and_invalid_envelope_frames() {
        assert_eq!(parse_onebot_frame("{not-json"), OneBotFrame::Malformed);
        assert_eq!(parse_onebot_frame("{}"), OneBotFrame::Malformed);
        assert_eq!(parse_onebot_frame("[]"), OneBotFrame::Malformed);
        assert_eq!(
            parse_onebot_frame(r#"{"post_type":"message","message_type":"group"}"#),
            OneBotFrame::Malformed
        );
        assert_eq!(
            parse_onebot_frame(
                r#"{"post_type":"notice","notice_type":"group_increase","self_id":10000,"group_id":10001,"user_id":10002,"operator_id":10003,"sub_type":"approve"}"#
            ),
            OneBotFrame::NonMessage
        );
        assert!(matches!(
            parse_onebot_frame(
                r#"{"post_type":"meta_event","meta_event_type":"heartbeat","self_id":10000,"interval":5000,"status":{"online":true}}"#
            ),
            OneBotFrame::Meta(_)
        ));
        assert!(matches!(
            parse_onebot_frame(
                r#"{"echo":"req-1","status":"ok","retcode":0,"data":{"message_id":77}}"#
            ),
            OneBotFrame::ApiResponse(_)
        ));
        for invalid in [
            r#"{"echo":"req-1","status":"failed","retcode":0}"#,
            r#"{"echo":"req-1","status":"async","retcode":0}"#,
            r#"{"echo":"req-1","status":"ok","retcode":1}"#,
            r#"{"echo":"req-1","status":"ok","retcode":-1}"#,
            r#"{"echo":"req-1","status":"" ,"retcode":0}"#,
            r#"{"echo":"req-1","status":"unknown","retcode":0}"#,
            r#"{"echo":"req-1","status":"ok"}"#,
            r#"{"echo":"req-1","retcode":0}"#,
            r#"{"echo":"req-1","status":"ok","retcode":"0"}"#,
        ] {
            assert!(
                matches!(
                    parse_onebot_frame(invalid),
                    OneBotFrame::InvalidApiResponse { .. }
                ),
                "must reject malformed envelope: {invalid}"
            );
        }
        for failed in [
            r#"{"echo":"req-1","status":"failed","retcode":1404}"#,
            r#"{"echo":"req-1","status":"failed","retcode":-1}"#,
            r#"{"echo":"req-1","status":"async","retcode":1}"#,
        ] {
            assert!(
                matches!(parse_onebot_frame(failed), OneBotFrame::ApiFailure { .. }),
                "must reject failed envelope: {failed}"
            );
        }

        let official = ConversationKey::parse("official:group:10001").expect("official key");
        assert!(resolve_outbound_target(&official).is_err());
        let foreign = ConversationKey::parse("feishu:dm:10001").expect("foreign key");
        assert!(resolve_outbound_target(&foreign).is_err());

        let group = ConversationKey::parse("group:10001").expect("group key");
        assert_eq!(
            resolve_outbound_target(&group).expect("group target"),
            ("send_group_msg", "group_id", 10_001)
        );
        let dm = ConversationKey::parse("dm:10002").expect("dm key");
        assert_eq!(
            resolve_outbound_target(&dm).expect("dm target"),
            ("send_private_msg", "user_id", 10_002)
        );
    }
}

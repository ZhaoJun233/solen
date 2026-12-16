//! Pure conversion between verified v2 events and the platform-neutral mailbox.
use super::crypto;
use serde_json::Value;
use solen_core::{
    channel::{ChannelKind, ConversationKey},
    content::ContentBlock,
    policy::ChatVisibility,
    ports::{DeferredEnrichment, InboundMessage, WebhookAdmissionRequest},
};
pub(super) fn safe(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}
fn id<'a>(v: &'a Value, path: &str) -> Option<&'a str> {
    v.pointer(path)?.as_str().filter(|s| safe(s))
}
#[derive(Clone)]
pub(super) struct Binding {
    pub chat: String,
    pub in_thread: bool,
    pub root: Option<String>,
    pub quote: Option<String>,
    pub images: Vec<String>,
}
fn parse_content(message: &Value, cap: usize) -> (String, Vec<String>) {
    let kind = message
        .get("message_type")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let value = message
        .get("content")
        .and_then(Value::as_str)
        .and_then(|s| crypto::object(s.as_bytes()))
        .unwrap_or_default();
    let mut text = String::new();
    let mut images = Vec::new();
    let mut image = |node: &Value, text: &mut String| {
        if let Some(key) = id(node, "/image_key")
            && images.len() < cap
        {
            images.push(key.to_owned());
        } else {
            text.push_str("[image omitted]");
        }
    };
    match kind {
        "text" => text.push_str(
            value
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        ),
        "image" => image(&value, &mut text),
        "post" => {
            let post = value
                .get("zh_cn")
                .or_else(|| value.get("en_us"))
                .unwrap_or(&value);
            text.push_str(
                post.get("title")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            );
            for row in post
                .get("content")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if !text.is_empty() {
                    text.push('\n');
                }
                for node in row.as_array().into_iter().flatten() {
                    if node.get("tag").and_then(Value::as_str) == Some("img") {
                        image(node, &mut text);
                    } else if let Some(s) = node.get("text").and_then(Value::as_str) {
                        text.push_str(s);
                    }
                }
            }
        }
        "audio" => text.push_str("[audio omitted]"),
        "file" => text.push_str("[file omitted]"),
        "media" | "video" => text.push_str("[video omitted]"),
        "interactive" => text.push_str("[card summary]"),
        _ => text.push_str("[message omitted]"),
    }
    (text, images)
}
pub(super) fn inbound(
    v: &Value,
    bot: Option<&str>,
    cap: usize,
) -> Result<(WebhookAdmissionRequest, Binding), &'static str> {
    if v.pointer("/header/event_type").and_then(Value::as_str) != Some("im.message.receive_v1") {
        return Err("ignored_event_type");
    }
    if v.pointer("/event/sender/sender_type")
        .and_then(Value::as_str)
        != Some("user")
    {
        return Err("ignored_sender_type");
    }
    let sender = id(v, "/event/sender/sender_id/open_id")
        .filter(|s| Some(*s) != bot)
        .ok_or("ignored_sender")?;
    let msg = v.pointer("/event/message").ok_or("ignored_message")?;
    let mid = id(msg, "/message_id").ok_or("ignored_message")?;
    let chat = id(msg, "/chat_id").ok_or("ignored_chat")?;
    let (key, visibility, mentions_bot) = match msg.get("chat_type").and_then(Value::as_str) {
        Some("p2p") => (format!("feishu:dm:{sender}"), ChatVisibility::Direct, true),
        Some("group") => {
            if bot.is_none() {
                aster_forge_logging::warn!("feishu_bot_open_id_unavailable");
            }
            let mentioned = bot.is_some_and(|bot| {
                msg.get("mentions")
                    .and_then(Value::as_array)
                    .is_some_and(|list| {
                        list.iter().any(|m| {
                            m.get("key").and_then(Value::as_str) != Some("@_all")
                                && id(m, "/id/open_id") == Some(bot)
                        })
                    })
            });
            (
                format!("feishu:group:{chat}"),
                ChatVisibility::Group,
                mentioned,
            )
        }
        _ => return Err("ignored_chat_type"),
    };
    let conversation_key = ConversationKey::parse(key).map_err(|_error| "ignored_chat")?;
    let root = id(msg, "/root_id").map(str::to_owned);
    let quote = id(msg, "/parent_id")
        .map(str::to_owned)
        .or_else(|| root.clone())
        .filter(|q| q != mid);
    let (text, images) = parse_content(msg, cap.min(5));
    let in_thread = msg
        .get("thread_id")
        .is_some_and(|v| !v.is_null() && v.as_str() != Some(""))
        || msg.get("chat_mode").and_then(Value::as_str) == Some("thread");
    let binding = Binding {
        chat: chat.to_owned(),
        in_thread,
        root,
        quote: quote.clone(),
        images: images.clone(),
    };
    let enrichment = (quote.is_some() || !images.is_empty()).then(|| DeferredEnrichment {
        channel: ChannelKind::Feishu,
        conversation_key: conversation_key.clone(),
        platform_msg_id: mid.to_owned(),
        quote_message_id: quote,
        image_locators: images,
    });
    let event_id = format!("message:{mid}");
    let mut dedup_keys = vec![event_id.clone()];
    if let Some(ev) = id(v, "/header/event_id") {
        dedup_keys.push(format!("event:{ev}"));
    }
    let message = InboundMessage {
        channel: ChannelKind::Feishu,
        conversation_key,
        event_id,
        platform_msg_id: Some(mid.to_owned()),
        sender_id: sender.to_owned(),
        sender_name: sender.to_owned(),
        visibility,
        mentions_bot,
        blocks: if text.is_empty() {
            vec![]
        } else {
            vec![ContentBlock::Text { text }]
        },
        model_alias: None,
    };
    Ok((
        WebhookAdmissionRequest {
            message,
            dedup_keys,
            enrichment,
            on_admitted: None,
        },
        binding,
    ))
}
pub(super) fn preview(response: &Value, mid: &str, chat: &str) -> Option<String> {
    let item = response
        .pointer("/data/items")?
        .as_array()?
        .iter()
        .find(|item| {
            id(item, "/message_id") == Some(mid)
                && id(item, "/chat_id") == Some(chat)
                && item
                    .get("deleted")
                    .is_none_or(|d| d.as_bool() == Some(false))
        })?;
    let content = crypto::object(item.pointer("/body/content")?.as_str()?.as_bytes())?;
    Some(content.get("text")?.as_str()?.chars().take(512).collect())
}

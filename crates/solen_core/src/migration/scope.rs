use crate::channel::{ChannelKind, ConversationKey};
use std::collections::BTreeMap;

/// Canonical key, isolated trust domain and optional legacy thread marker.
#[derive(Debug, PartialEq, Eq)]
pub struct LegacyScope {
    /// New conversation identity.
    pub key: ConversationKey,
    /// Attested platform.
    pub channel: ChannelKind,
    /// Operator review required for a projected thread.
    pub threaded: bool,
    /// Original account boundary, checked before projecting a versioned key.
    pub account: Option<String>,
    /// Original driver instance when supplied by a versioned key.
    pub instance: Option<String>,
}

impl LegacyScope {
    /// Converts the structured legacy conversation identity, including nested memory identities.
    #[must_use]
    pub fn structured(platform: &str, kind: &str, target: &str, thread: &str) -> Option<Self> {
        let (prefix, channel) = match platform.to_ascii_lowercase().as_str() {
            "private" | "qq" | "onebot" | "qq.private" | "qq_private" => {
                ("", ChannelKind::QqPrivate)
            }
            "official" | "qq.official" | "qq_official" => ("official:", ChannelKind::QqOfficial),
            "feishu" | "lark" => ("feishu:", ChannelKind::Feishu),
            "local" => ("local:", ChannelKind::Local),
            _ => return None,
        };
        let tag = match kind.to_ascii_lowercase().as_str() {
            "group" | "groupchat" | "channel" | "channelchat" => "group:",
            "dm" | "private" | "direct" | "privatechat" => "dm:",
            "local" if channel == ChannelKind::Local => "",
            _ => return None,
        };
        if target.is_empty()
            || target.contains(char::is_whitespace)
            || thread.contains(char::is_whitespace)
            || target == "*"
        {
            return None;
        }
        let mut canonical = format!("{prefix}{tag}{target}");
        if !thread.is_empty() {
            canonical.push_str(":thread:");
            canonical.push_str(thread);
        }
        let key = ConversationKey::parse(canonical).ok()?;
        key.matches_channel_trust_domain(channel).then_some(Self {
            key,
            channel,
            threaded: !thread.is_empty(),
            account: None,
            instance: None,
        })
    }
}

/// Projects supported legacy identities. Workbench and invalid domains never default to private.
#[must_use]
pub fn normalize_legacy_scope(raw: &str) -> Option<LegacyScope> {
    if raw.len() > 512 || raw.contains(char::is_control) {
        return None;
    }
    if raw.get(..4)?.eq_ignore_ascii_case("v=1;") {
        let mut parts = BTreeMap::new();
        for part in raw.split(';') {
            let (name, value) = part.split_once('=')?;
            let decoded = unescape(value)?;
            if decoded.contains(char::is_control)
                || parts.insert(name.to_ascii_lowercase(), decoded).is_some()
            {
                return None;
            }
        }
        let mut scope = LegacyScope::structured(
            parts.get("platform")?,
            parts.get("kind")?,
            parts.get("target")?,
            parts.get("thread").map_or("", String::as_str),
        )?;
        scope.account = parts.remove("account");
        scope.instance = parts.remove("instance");
        if let Some(id) = parts.remove("instanceid") {
            if scope.instance.as_ref().is_some_and(|v| v != &id) {
                return None;
            }
            scope.instance = Some(id);
        }
        return Some(scope);
    }
    let (head, rest) = raw.split_once(':')?;
    match head.to_ascii_lowercase().as_str() {
        "local" => LegacyScope::structured("local", "local", rest, ""),
        "official" | "feishu" => {
            let (kind, target) = rest.split_once(':')?;
            legacy_simple(head, kind, target)
        }
        _ => legacy_simple("qq", head, rest),
    }
}

fn legacy_simple(platform: &str, kind: &str, target: &str) -> Option<LegacyScope> {
    if !matches!(
        kind.to_ascii_lowercase().as_str(),
        "group" | "dm" | "private"
    ) {
        return None;
    }
    LegacyScope::structured(platform, kind, target, "")
}

fn unescape(value: &str) -> Option<String> {
    let mut bytes = value.bytes();
    let mut result = Vec::new();
    while let Some(byte) = bytes.next() {
        result.push(if byte == b'%' {
            let high = char::from(bytes.next()?).to_digit(16)?;
            let low = char::from(bytes.next()?).to_digit(16)?;
            u8::try_from(high << 4 | low).ok()?
        } else {
            byte
        });
    }
    String::from_utf8(result).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn projects_only_known_legacy_scopes() {
        for (raw, canonical) in [
            ("private:10001", "dm:10001"),
            ("official:private:10001", "official:dm:10001"),
            ("feishu:group:10001", "feishu:group:10001"),
            (
                "v=1;platform=qq.official;account=a;kind=direct;target=%31;thread=t",
                "official:dm:1:thread:t",
            ),
        ] {
            let normalized = normalize_legacy_scope(raw).expect("accepted");
            assert_eq!(normalized.key.as_str(), canonical);
            assert!(
                normalized
                    .key
                    .matches_channel_trust_domain(normalized.channel)
            );
        }
        for bad in [
            "WORKSPACE:owner",
            "dm:",
            "official:local:x",
            "group:\n",
            "v=1;platform=qq;kind=group;target=%00",
            "v=1;platform=other;kind=group;target=1",
        ] {
            assert!(normalize_legacy_scope(bad).is_none());
        }
    }
}

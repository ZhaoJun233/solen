//! Multi-channel trust boundary types and conversation key invariants.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Prefix reserved strictly for QQ Official Open Platform conversations.
pub const OFFICIAL_CHANNEL_PREFIX: &str = "official:";

/// Supported Solen Bot messaging channels (workbench channel retired per RFC 0002).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    /// QQ private protocol via `OneBot` v11 (`NapCat`).
    QqPrivate,
    /// QQ Official Open Platform (strictly isolated from private whitelist and memory).
    QqOfficial,
    /// Feishu / Lark Open Platform (`WebSocket` and signed Webhook).
    Feishu,
    /// Synthetic local CLI / test sandbox channel.
    Local,
}

impl ChannelKind {
    /// Returns the stable machine-readable channel identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QqPrivate => "qq_private",
            Self::QqOfficial => "qq_official",
            Self::Feishu => "feishu",
            Self::Local => "local",
        }
    }

    /// Returns `true` when this channel requires the `official:` trust-domain prefix.
    #[must_use]
    pub const fn requires_official_prefix(self) -> bool {
        matches!(self, Self::QqOfficial)
    }
}

/// Validation failures when constructing or deserializing a [`ConversationKey`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConversationKeyError {
    /// Key was empty or whitespace-only.
    #[error("conversation key must not be empty")]
    Empty,
    /// Key contained leading or trailing whitespace that could confuse prefix checks.
    #[error("conversation key must not have leading or trailing whitespace")]
    SurroundingWhitespace,
    /// Key contained ASCII/Unicode control characters or newlines.
    #[error("conversation key must not contain control characters")]
    ControlCharacters,
}

/// Validated canonical key identifying a single conversation scope.
///
/// Deserialization routes strictly through [`ConversationKey::parse`] via `#[serde(try_from)]`
/// so untrusted JSON/API/storage inputs cannot bypass `official:` trust-domain invariants.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct ConversationKey(String);

impl TryFrom<String> for ConversationKey {
    type Error = ConversationKeyError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl ConversationKey {
    /// Validates and constructs a [`ConversationKey`] (Fail-Closed on blank, padded, or control input).
    ///
    /// # Errors
    /// Returns [`ConversationKeyError`] when empty, padded with whitespace, or containing control chars.
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, ConversationKeyError> {
        let s = raw.as_ref();
        if s.chars().any(char::is_control) {
            return Err(ConversationKeyError::ControlCharacters);
        }
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err(ConversationKeyError::Empty);
        }
        if trimmed.len() != s.len() {
            return Err(ConversationKeyError::SurroundingWhitespace);
        }
        Ok(Self(trimmed.to_owned()))
    }

    /// Returns the raw canonical key string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns `true` if the conversation belongs to the isolated QQ Official trust domain
    /// (case-insensitive prefix check prevents mixed-case bypasses such as `OFFICIAL:`).
    #[must_use]
    pub fn is_official(&self) -> bool {
        self.0
            .split_once(':')
            .is_some_and(|(prefix, _rest)| prefix.eq_ignore_ascii_case("official"))
    }

    /// Checks whether this key is permitted on the given [`ChannelKind`] (Fail-Closed).
    #[must_use]
    pub fn matches_channel_trust_domain(&self, channel: ChannelKind) -> bool {
        self.is_official() == channel.requires_official_prefix()
    }
}

#[cfg(test)]
mod tests {
    use super::{ChannelKind, ConversationKey, ConversationKeyError};

    #[test]
    fn official_prefix_is_strictly_isolated() {
        let official = ConversationKey::parse("official:group:10001").expect("official key");
        assert!(official.is_official());
        assert!(official.matches_channel_trust_domain(ChannelKind::QqOfficial));
        assert!(!official.matches_channel_trust_domain(ChannelKind::QqPrivate));
        assert!(!official.matches_channel_trust_domain(ChannelKind::Feishu));
        assert!(!official.matches_channel_trust_domain(ChannelKind::Local));

        let mixed_case = ConversationKey::parse("OFFICIAL:group:10001").expect("mixed-case key");
        assert!(mixed_case.is_official());
        assert!(!mixed_case.matches_channel_trust_domain(ChannelKind::QqPrivate));

        let private_group = ConversationKey::parse("group:10001").expect("private key");
        assert!(!private_group.is_official());
        assert!(private_group.matches_channel_trust_domain(ChannelKind::QqPrivate));
        assert!(private_group.matches_channel_trust_domain(ChannelKind::Feishu));
        assert!(private_group.matches_channel_trust_domain(ChannelKind::Local));
        assert!(!private_group.matches_channel_trust_domain(ChannelKind::QqOfficial));
    }

    #[test]
    fn rejects_empty_padded_and_control_character_keys() {
        assert_eq!(
            ConversationKey::parse("   "),
            Err(ConversationKeyError::Empty)
        );
        assert_eq!(
            ConversationKey::parse(" official:group:10001"),
            Err(ConversationKeyError::SurroundingWhitespace)
        );
        assert_eq!(
            ConversationKey::parse("group:10001\nfake"),
            Err(ConversationKeyError::ControlCharacters)
        );
        assert_eq!(ChannelKind::QqPrivate.as_str(), "qq_private");
        assert_eq!(ChannelKind::QqOfficial.as_str(), "qq_official");
        assert_eq!(ChannelKind::Feishu.as_str(), "feishu");
        assert_eq!(ChannelKind::Local.as_str(), "local");
    }

    #[test]
    fn deserialize_enforces_all_conversation_key_invariants() {
        let ok: ConversationKey =
            serde_json::from_str(r#""official:group:10001""#).expect("valid official key");
        assert!(ok.is_official());

        assert!(serde_json::from_str::<ConversationKey>(r#""""#).is_err());
        assert!(serde_json::from_str::<ConversationKey>(r#""   ""#).is_err());
        assert!(serde_json::from_str::<ConversationKey>(r#""group:10001\nfake""#).is_err());
        assert!(serde_json::from_str::<ConversationKey>(r#"" official:group:10001""#).is_err());
        assert!(serde_json::from_str::<ConversationKey>(r#""official:group:10001 ""#).is_err());
    }
}

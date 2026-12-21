use crate::error::ApiError;
use axum::{
    extract::Query,
    http::{HeaderMap, StatusCode, Uri, header},
};
use serde::{Deserialize, de::DeserializeOwned};
use solen_core::{
    channel::{ChannelKind, ConversationKey},
    error::ErrorKind,
    policy::{
        DirectAllowlist, RuleValidationError, validate_access_rule_fields,
        validate_rule_key as validate_policy_rule_key,
    },
    ports::{AccessRule, ConversationCursor, ConversationDomain, ConversationListQuery},
};

pub(crate) fn query<T: DeserializeOwned>(uri: &Uri) -> Result<T, ApiError> {
    Query::<T>::try_from_uri(uri)
        .map(|v| v.0)
        .map_err(|_err| ApiError::invalid())
}
pub(crate) fn json<T: DeserializeOwned>(headers: &HeaderMap, bytes: &[u8]) -> Result<T, ApiError> {
    let mut types = headers.get_all(header::CONTENT_TYPE).iter();
    if !types
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(';').next())
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("application/json"))
        || types.next().is_some()
    {
        return Err(ApiError::permanent(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
        ));
    }
    // Serde structs also accept positional arrays, which are outside the JSON object contract.
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(ApiError::invalid());
    }
    serde_json::from_slice(bytes).map_err(|_err| ApiError::invalid())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Empty {}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Secret {
    pub value: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    limit: Option<usize>,
    cursor_last_active_unix: Option<String>,
    cursor_conversation_key: Option<String>,
    channel: Option<ChannelKind>,
    muted: Option<bool>,
    domain: Option<ConversationDomain>,
}
pub(crate) fn limit(value: usize) -> Result<usize, ApiError> {
    (1..=100)
        .contains(&value)
        .then_some(value)
        .ok_or_else(ApiError::invalid)
}
pub(crate) fn page(uri: &Uri) -> Result<ConversationListQuery, ApiError> {
    let p: Page = query(uri)?;
    let invalid = || ApiError::permanent(StatusCode::BAD_REQUEST, "invalid_cursor");
    let cursor = match (p.cursor_last_active_unix, p.cursor_conversation_key) {
        (None, None) => None,
        (Some(ts), Some(key)) => Some(ConversationCursor {
            cursor_last_active_unix: ts.parse().map_err(|_err| invalid())?,
            cursor_conversation_key: ConversationKey::parse(key).map_err(|_err| invalid())?,
        }),
        _ => return Err(invalid()),
    };
    Ok(ConversationListQuery {
        limit: limit(p.limit.unwrap_or(50))?,
        cursor,
        channel: p.channel,
        muted: p.muted,
        domain: p.domain,
    })
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Facts {
    pub scope_key: ConversationKey,
    #[serde(default)]
    pub q: String,
    pub limit: Option<usize>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Rules {
    pub scope_key: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeleteRule {
    pub scope_key: String,
    pub principal_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Rule {
    scope_key: String,
    principal_id: String,
    role: solen_core::policy::PrincipalRole,
    direct_allowlisted: bool,
    allowed_tools: Vec<String>,
}

pub(crate) fn validate_rule_key(scope: &str, principal: &str) -> Result<(), ApiError> {
    validate_policy_rule_key(scope, principal).map_err(rule_validation_error)
}

impl Rule {
    pub(crate) fn validated(self, now: i64) -> Result<AccessRule, ApiError> {
        let direct_allowlist = if self.direct_allowlisted {
            DirectAllowlist::Allowlisted
        } else {
            DirectAllowlist::NotAllowlisted
        };
        validate_access_rule_fields(
            &self.scope_key,
            &self.principal_id,
            self.role,
            direct_allowlist,
            &self.allowed_tools,
        )
        .map_err(rule_validation_error)?;
        Ok(AccessRule {
            scope_key: self.scope_key,
            principal_id: self.principal_id,
            role: self.role,
            direct_allowlisted: self.direct_allowlisted,
            allowed_tools: self.allowed_tools,
            updated_unix: now,
        })
    }
}

fn rule_validation_error(error: RuleValidationError) -> ApiError {
    let code = error.code();
    if code == "invalid_request" {
        ApiError::permanent(StatusCode::BAD_REQUEST, code)
    } else {
        ApiError::new(StatusCode::FORBIDDEN, code, ErrorKind::PolicyDenied)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Reminders {
    pub conversation_key: ConversationKey,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Cancel {
    pub conversation_key: ConversationKey,
    pub id: String,
}

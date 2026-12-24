//! Event-specific shape checks shared by both WS transports.
use serde_json::{Map, Value};

type Object = Map<String, Value>;

pub(super) fn nonnegative_i64(value: &Value) -> Option<u64> {
    u64::try_from(value.as_i64()?).ok()
}

fn int32(value: &Value) -> Option<i32> {
    i32::try_from(value.as_i64()?).ok()
}

pub(super) fn positive_id(raw: &str) -> bool {
    raw.parse::<i64>()
        .is_ok_and(|n| n > 0 && n.to_string() == raw)
}

// OneBot message IDs are signed, unlike account and group IDs.
pub(super) fn message_id(raw: &str) -> bool {
    raw.parse::<i64>()
        .is_ok_and(|n| n != 0 && n.to_string() == raw)
}

pub(super) fn id(value: &Value) -> Option<String> {
    super::json_scalar_to_string(value).filter(|s| positive_id(s))
}

fn text(obj: &Object, key: &str) -> bool {
    obj.get(key)
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
}

fn subtype(obj: &Object, allowed: &[&str]) -> bool {
    obj.get("sub_type")
        .and_then(Value::as_str)
        .is_some_and(|s| allowed.contains(&s))
}

pub(super) fn valid_common(obj: &Object) -> bool {
    obj.get("self_id").and_then(id).is_some()
        && obj
            .get("time")
            .is_none_or(|v| v.as_i64().is_some_and(|n| n > 0))
        && ["user_id", "group_id", "target_id", "operator_id"]
            .iter()
            .all(|key| obj.get(*key).is_none_or(|v| id(v).is_some()))
        && obj
            .get("message_id")
            .is_none_or(|v| super::json_scalar_to_string(v).is_some_and(|s| message_id(&s)))
}

pub(super) fn valid_message(obj: &Object, kind: &str) -> bool {
    let allowed: &[&str] = match kind {
        "group" => &["normal", "anonymous", "notice"],
        "private" if !obj.contains_key("group_id") => &["friend", "group", "other"],
        _ => return false,
    };
    if obj.contains_key("sub_type") && !subtype(obj, allowed) {
        return false;
    }
    if let Some(sender) = obj.get("sender") {
        let Some(fields) = sender.as_object() else {
            return false;
        };
        if let Some(sender_id) = fields.get("user_id")
            && id(sender_id) != obj.get("user_id").and_then(id)
        {
            return false;
        }
        if !["nickname", "card", "area", "level", "title"]
            .iter()
            .all(|k| fields.get(*k).is_none_or(Value::is_string))
            || fields
                .get("age")
                .is_some_and(|v| int32(v).is_none_or(|age| age < 0))
            || fields
                .get("sex")
                .is_some_and(|v| !matches!(v.as_str(), Some("male" | "female" | "unknown")))
            || fields
                .get("role")
                .is_some_and(|v| !matches!(v.as_str(), Some("owner" | "admin" | "member")))
        {
            return false;
        }
    }
    if obj.get("font").is_some_and(|v| int32(v).is_none()) {
        return false;
    }
    match obj.get("anonymous") {
        None | Some(Value::Null) => !subtype(obj, &["anonymous"]),
        Some(Value::Object(a)) => {
            kind == "group"
                && (!obj.contains_key("sub_type") || subtype(obj, &["anonymous"]))
                && a.get("id").and_then(id).is_some()
                && text(a, "name")
                && text(a, "flag")
        }
        _ => false,
    }
}

pub(super) fn request(obj: &Object) -> bool {
    obj.contains_key("user_id")
        && text(obj, "flag")
        && obj.get("comment").is_none_or(Value::is_string)
        && match obj.get("request_type").and_then(Value::as_str) {
            Some("friend") => !obj.contains_key("sub_type") && !obj.contains_key("group_id"),
            Some("group") => obj.contains_key("group_id") && subtype(obj, &["add", "invite"]),
            _ => false,
        }
}

pub(super) fn notice(obj: &Object) -> bool {
    if !obj.contains_key("user_id") {
        return false;
    }
    let group = obj.contains_key("group_id");
    // Check v11 variant fields without excluding unrelated adapter extensions.
    let fields = |required: &[&str]| {
        [
            "sub_type",
            "operator_id",
            "target_id",
            "honor_type",
            "duration",
            "file",
            "message_id",
        ]
        .iter()
        .all(|key| obj.contains_key(*key) == required.contains(key))
    };
    match obj.get("notice_type").and_then(Value::as_str) {
        Some("friend_add") => !group && fields(&[]),
        Some("friend_recall") => !group && fields(&["message_id"]),
        Some("group_recall") => group && fields(&["operator_id", "message_id"]),
        Some("group_admin") => group && fields(&["sub_type"]) && subtype(obj, &["set", "unset"]),
        Some("group_decrease") => {
            group
                && fields(&["sub_type", "operator_id"])
                && match obj.get("sub_type").and_then(Value::as_str) {
                    Some("leave") => {
                        obj.get("operator_id").and_then(id) == obj.get("user_id").and_then(id)
                    }
                    Some("kick_me") => {
                        obj.get("self_id").and_then(id) == obj.get("user_id").and_then(id)
                    }
                    Some("kick") => {
                        obj.get("self_id").and_then(id) != obj.get("user_id").and_then(id)
                    }
                    _ => false,
                }
        }
        Some("group_increase") => {
            group && fields(&["sub_type", "operator_id"]) && subtype(obj, &["approve", "invite"])
        }
        Some("group_ban") => {
            group
                && fields(&["sub_type", "operator_id", "duration"])
                && subtype(obj, &["ban", "lift_ban"])
                && obj.get("duration").and_then(nonnegative_i64).is_some()
        }
        Some("group_upload") => {
            group
                && fields(&["file"])
                && obj
                    .get("file")
                    .and_then(Value::as_object)
                    .is_some_and(|file| {
                        text(file, "id")
                            && text(file, "name")
                            && file.get("size").and_then(nonnegative_i64).is_some()
                            && file.get("busid").and_then(Value::as_i64).is_some()
                    })
        }
        Some("notify") => match obj.get("sub_type").and_then(Value::as_str) {
            // Private poke extensions omit group_id. Standard group poke includes it.
            Some("poke") => fields(&["sub_type", "target_id"]),
            Some("lucky_king") => group && fields(&["sub_type", "target_id"]),
            Some("honor") => {
                group
                    && fields(&["sub_type", "honor_type"])
                    && matches!(
                        obj.get("honor_type").and_then(Value::as_str),
                        Some("talkative" | "performer" | "emotion")
                    )
            }
            _ => false,
        },
        _ => false,
    }
}

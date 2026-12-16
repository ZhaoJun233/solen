use super::{
    Json, Plan, Result, field, json_error,
    schema::{Meta, entries},
    string,
};
use solen_core::config::ConversationPacingOverride;
use std::collections::BTreeMap;
const KEY: &str = "configuration_conversation_profiles";

fn clamp(json: &Json, key: &str, min: i64, max: i64, plan: &mut Plan) -> Option<u64> {
    let value = field(json, key).as_i64()?;
    if value < min || value > max {
        plan.count("profile_pacing_clamped");
    }
    Some(value.clamp(min, max).unsigned_abs())
}
fn review(item: &Json, plan: &mut Plan) {
    let style = field(item, "style");
    if ["personaOverride", "personaAppend"]
        .iter()
        .any(|key| !string(style, key).trim().is_empty())
    {
        plan.count("skipped_profile_style_overrides");
        plan.count("conversation_profile_style_manual_review");
    }
    let caps = field(item, "capabilities");
    if field(caps, "features")
        .as_array()
        .is_some_and(|v| !v.is_empty())
        || field(caps, "toolTier").as_i64().is_some_and(|v| v != 0)
        || !matches!(string(caps, "toolTier"), "" | "Inherit")
    {
        plan.count("skipped_profile_capability_overrides");
        plan.count("conversation_profile_capabilities_retired");
    }
}
pub(super) fn convert(
    meta: &Meta,
    plan: &mut Plan,
    exists: impl Fn(&super::LegacyScope) -> bool,
) -> Result<BTreeMap<String, String>> {
    let mut results = BTreeMap::new();
    for item in entries(meta, KEY, "entries")? {
        let key = field(item, "key");
        let raw = string(key, "conversationKey");
        let driver = field(key, "driver");
        if raw.is_empty() || (!driver.is_null() && string(driver, "platformId").is_empty()) {
            plan.count("invalid_conversation_profile_identity");
            continue;
        }
        let Some(scope) = super::memory::scope(key, item, plan) else {
            plan.count("invalid_conversation_profile_identity");
            continue;
        };
        if !exists(&scope) {
            plan.count("orphan_conversation_profile_skipped");
            continue;
        }
        review(item, plan);
        let obj = field(item, "pacing");
        if obj.is_null() {
            continue;
        }
        if !obj.is_object() {
            return Err(json_error(KEY));
        }
        for field_name in [
            "privateContinuationWaitSeconds",
            "suitabilityThreshold",
            "maxContextMessages",
            "proactiveQuietSeconds",
        ] {
            if !field(obj, field_name).is_null() {
                plan.count("skipped_profile_pacing_fields");
            }
        }
        let toggle = field(obj, "proactiveEnabled");
        let interjection_enabled = if toggle.as_i64() == Some(1)
            || string(obj, "proactiveEnabled").eq_ignore_ascii_case("enabled")
        {
            if scope.key.is_official() {
                plan.warn(
                    "official_profile_interjection_blocked",
                    scope.key.as_str(),
                    1,
                );
                Some(false)
            } else {
                Some(true)
            }
        } else if toggle.as_i64() == Some(2)
            || string(obj, "proactiveEnabled").eq_ignore_ascii_case("disabled")
        {
            Some(false)
        } else {
            None
        };
        let pacing = ConversationPacingOverride {
            debounce_ms: clamp(obj, "groupContinuationWaitSeconds", 0, 5, plan)
                .map(|v| v.saturating_mul(1000)),
            interjection_enabled,
            interjection_probability: clamp(obj, "groupInterjectionProbability", 0, 20, plan)
                .and_then(|v| u8::try_from(v).ok()),
            interjection_cooldown_secs: clamp(
                obj,
                "groupInterjectionCooldownSeconds",
                30,
                i64::from(u32::MAX),
                plan,
            )
            .and_then(|v| u32::try_from(v).ok()),
            ..ConversationPacingOverride::default()
        };
        pacing.validate().map_err(|_err| json_error(KEY))?;
        if pacing != ConversationPacingOverride::default() {
            let encoded = serde_json::to_string(&pacing).map_err(|_err| json_error(KEY))?;
            if raw == scope.key.as_str() {
                results.insert(raw.into(), encoded);
            } else {
                results.entry(scope.key.as_str().into()).or_insert(encoded);
            }
        }
    }
    Ok(results)
}

//! Single Fail-Closed `OneBot` v11 API envelope validator shared by HTTP and `WebSocket` actions.
//! Missing `status`/`retcode`, unexpected status, or non-zero `retcode` are rejected explicitly.

use serde_json::Value;
use solen_core::error::SolenError;

use super::protocol::{OneBotApiResponse, json_scalar_to_string};

/// Validates a parsed `OneBot` v11 API response envelope. Only `status == "ok"` with
/// `retcode == 0` and both fields present is accepted.
///
/// # Errors
/// Returns [`SolenError::Permanent`] for non-object bodies, missing or mistyped fields,
/// unexpected status values, or non-zero return codes.
pub fn validate_onebot_api_envelope(
    action: &str,
    body: &Value,
) -> Result<OneBotApiResponse, SolenError> {
    let Some(obj) = body.as_object() else {
        return Err(invalid_envelope(action, "envelope is not a JSON object"));
    };
    let Some(status) = obj.get("status").and_then(Value::as_str) else {
        return Err(invalid_envelope(action, "envelope missing string status"));
    };
    let Some(retcode) = obj.get("retcode").and_then(Value::as_i64) else {
        return Err(invalid_envelope(action, "envelope missing integer retcode"));
    };
    if status != "ok" || retcode != 0 {
        return Err(SolenError::Permanent {
            component: "channels",
            detail: format!("onebot api '{action}' failed (retcode={retcode})"),
        });
    }
    let echo = match obj.get("echo") {
        None => String::new(),
        Some(value) => json_scalar_to_string(value)
            .filter(|v| !v.is_empty() && v.trim() == v)
            .ok_or_else(|| invalid_envelope(action, "invalid echo"))?,
    };
    Ok(OneBotApiResponse {
        echo,
        status: status.to_owned(),
        retcode,
        data: obj.get("data").cloned().unwrap_or(Value::Null),
    })
}

/// Parses and validates an HTTP API response body using the single Fail-Closed envelope rules.
///
/// # Errors
/// Returns [`SolenError::Permanent`] for empty, malformed, or invalid envelopes.
pub fn parse_onebot_http_response(
    action: &str,
    body: &[u8],
) -> Result<OneBotApiResponse, SolenError> {
    let parsed: Value = serde_json::from_slice(body)
        .map_err(|_err| invalid_envelope(action, "response body is not valid JSON"))?;
    validate_onebot_api_envelope(action, &parsed)
}

fn invalid_envelope(action: &str, reason: &str) -> SolenError {
    SolenError::Permanent {
        component: "channels",
        detail: format!("onebot api '{action}' invalid envelope: {reason}"),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use solen_core::error::ErrorKind;

    use super::{parse_onebot_http_response, validate_onebot_api_envelope};

    #[test]
    fn rejects_empty_malformed_and_missing_field_envelopes() {
        let invalid_bodies: [&[u8]; 5] = [b"", b"   ", b"not-json", b"[]", b"\"ok\""];
        for body in invalid_bodies {
            let err = parse_onebot_http_response("send_group_msg", body).expect_err("must reject");
            assert_eq!(err.kind(), ErrorKind::Permanent);
        }
        for value in [
            json!({"status":"ok","retcode":0,"echo":[]}),
            json!({"status":"ok","retcode":0,"echo":" "}),
            json!({}),
            json!({"status": "ok"}),
            json!({"retcode": 0}),
            json!({"status": "ok", "retcode": "0"}),
            json!({"status": 1, "retcode": 0}),
            json!({"status": "failed", "retcode": 0}),
            json!({"status": "async", "retcode": 0}),
            json!({"status": "ok", "retcode": 100}),
            json!({"status": "ok", "retcode": -1}),
        ] {
            let err =
                validate_onebot_api_envelope("send_group_msg", &value).expect_err("must reject");
            assert_eq!(err.kind(), ErrorKind::Permanent);
        }
    }

    #[test]
    fn accepts_strict_ok_envelope_and_extracts_data() {
        let body = br#"{"status":"ok","retcode":0,"echo":"req-1","data":{"message_id":77}}"#;
        let resp = parse_onebot_http_response("send_group_msg", body).expect("valid envelope");
        assert_eq!(resp.echo, "req-1");
        assert_eq!(resp.status, "ok");
        assert_eq!(resp.retcode, 0);
        assert_eq!(resp.data.get("message_id"), Some(&json!(77)));
    }
}

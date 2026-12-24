//! Only synchronous success returns data. Valid failures still prove WS liveness.

use serde_json::{Map, Value};
use solen_core::error::SolenError;

use super::protocol::{OneBotApiResponse, json_scalar_to_string};

pub(super) enum EnvelopeError {
    Failure(i64),
    Invalid(&'static str),
}

impl EnvelopeError {
    pub(super) fn detail(&self, action: &str) -> String {
        match self {
            Self::Failure(code) => format!("onebot api '{action}' failed (retcode={code})"),
            Self::Invalid(reason) => format!("onebot api '{action}' invalid envelope: {reason}"),
        }
    }
}

pub(super) fn echo_token(value: &Value) -> Option<String> {
    json_scalar_to_string(value).filter(|v| !v.is_empty() && v.trim() == v)
}

pub(super) fn classify_response(
    obj: &Map<String, Value>,
    echo: &str,
) -> Result<OneBotApiResponse, EnvelopeError> {
    use EnvelopeError::{Failure, Invalid};
    let status = obj
        .get("status")
        .and_then(Value::as_str)
        .ok_or(Invalid("missing string status"))?;
    let retcode = obj
        .get("retcode")
        .and_then(Value::as_i64)
        .ok_or(Invalid("missing integer retcode"))?;
    let data = obj.get("data").unwrap_or(&Value::Null);
    match (status, retcode) {
        ("ok", 0) => Ok(OneBotApiResponse {
            echo: echo.to_owned(),
            status: status.to_owned(),
            retcode,
            data: data.clone(),
        }),
        // OneBot v11 async acceptance has no synchronous result payload.
        ("async", 1) if !data.is_null() => Err(Invalid("unexpected async data")),
        ("async", 1) => Err(Failure(retcode)),
        ("failed", code) if !matches!(code, 0 | 1) => Err(Failure(code)),
        _ => Err(Invalid("inconsistent status and retcode")),
    }
}

fn validate_onebot_api_envelope(
    action: &str,
    body: &Value,
) -> Result<OneBotApiResponse, SolenError> {
    let Some(obj) = body.as_object() else {
        return Err(invalid_envelope(action, "envelope is not a JSON object"));
    };
    let echo = match obj.get("echo") {
        None => String::new(),
        Some(value) => echo_token(value).ok_or_else(|| invalid_envelope(action, "invalid echo"))?,
    };
    classify_response(obj, &echo).map_err(|err| SolenError::Permanent {
        component: "channels",
        detail: err.detail(action),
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

fn invalid_envelope(action: &str, reason: &'static str) -> SolenError {
    SolenError::Permanent {
        component: "channels",
        detail: EnvelopeError::Invalid(reason).detail(action),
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

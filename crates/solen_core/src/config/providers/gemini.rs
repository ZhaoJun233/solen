use super::{ConfigError, validate_provider_base_url};

fn invalid(detail: &str) -> ConfigError {
    ConfigError::InvalidProvider {
        detail: detail.to_owned(),
    }
}

pub(super) fn model_mismatch() -> ConfigError {
    invalid("Gemini model conflicts with the model locked by base_url")
}

// Decode only for comparisons; never reserialize gateway query parameters.
fn decoded(raw: &str) -> Vec<u8> {
    let mut bytes = raw.bytes();
    let mut output = Vec::with_capacity(raw.len());
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let mut pair = bytes.clone();
            if let (Some(a), Some(b)) = (pair.next(), pair.next())
                && let (Some(high), Some(low)) =
                    (char::from(a).to_digit(16), char::from(b).to_digit(16))
                && let Ok(value) = u8::try_from((high << 4) | low)
            {
                output.push(value);
                bytes = pair;
                continue;
            }
        }
        output.push(byte);
    }
    output
}

/// Returns the model fixed by a full Gemini operation, or `None` for a base prefix.
///
/// # Errors
/// Rejects non-streaming operations, ambiguous operation paths and non-SSE `alt` values.
pub fn gemini_endpoint_model(raw: &str) -> Result<Option<&str>, ConfigError> {
    validate_provider_base_url(raw)?;
    let (target, query) = raw.split_once('?').unwrap_or((raw, ""));
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if decoded(key).eq_ignore_ascii_case(b"alt") && decoded(value) != b"sse" {
            return Err(invalid("Gemini streaming requires alt=sse"));
        }
    }
    let path = target
        .split_once("://")
        .and_then(|(_, rest)| rest.split_once('/'))
        .map_or("", |(_, path)| path);
    if path
        .split('/')
        .any(|segment| matches!(decoded(segment).as_slice(), b"." | b".."))
    {
        return Err(invalid("ambiguous Gemini base_url path"));
    }
    let mut segments = path.trim_end_matches('/').rsplit('/');
    let operation = segments.next().unwrap_or_default();
    let decoded_operation = decoded(operation);
    let mut parts = decoded_operation.rsplitn(2, |byte| *byte == b':');
    let (Some(method), Some(_)) = (parts.next(), parts.next()) else {
        return Ok(None);
    };
    if method.eq_ignore_ascii_case(b"generateContent") {
        return Err(invalid(
            "Gemini :generateContent is unsupported; use :streamGenerateContent",
        ));
    }
    if !method.eq_ignore_ascii_case(b"streamGenerateContent") {
        return Ok(None);
    }
    // The wire encoder recognizes a literal operation suffix. Ambiguous escapes
    // must not silently convert a fixed operation into an appendable prefix.
    let model = operation
        .strip_suffix(":streamGenerateContent")
        .filter(|model| {
            !model.is_empty() && !model.contains(['%', ':']) && !matches!(*model, "." | "..")
        });
    match (segments.next(), model) {
        (Some("models"), Some(name)) => Ok(Some(name)),
        _ => Err(invalid(
            "expected Gemini /models/<model>:streamGenerateContent",
        )),
    }
}

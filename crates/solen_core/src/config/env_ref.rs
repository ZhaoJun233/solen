//! Shared syntax for environment-backed secret references, independent of lookup policy.

/// Accepts exactly the ASCII identifier grammar `[A-Za-z_][A-Za-z0-9_]*`.
#[must_use]
pub fn is_valid_env_var_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Borrows the name from one complete `${NAME}` reference without trimming or expanding it.
/// `None` covers both non-references and malformed input. Callers supporting database keys
/// must reject a malformed `${` prefix rather than treating it as a key.
#[must_use]
pub fn parse_env_var_ref(reference: &str) -> Option<&str> {
    let name = reference.strip_prefix("${")?.strip_suffix('}')?;
    is_valid_env_var_name(name).then_some(name)
}

/// Checks a canonical encrypted-store key or an entire environment reference, without lookup.
#[must_use]
pub fn is_valid_secret_ref(value: &str) -> bool {
    if value.starts_with("${") {
        return parse_env_var_ref(value).is_some();
    }
    !value.is_empty()
        && value.trim() == value
        && value.len() <= 128
        && !value.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use crate::config::{is_valid_env_var_name, parse_env_var_ref};

    #[test]
    fn env_names_and_references_share_the_ascii_grammar() {
        for name in ["A", "z", "_", "_1", "Test_VAR_09"] {
            assert!(is_valid_env_var_name(name));
            let reference = format!("${{{name}}}");
            assert_eq!(parse_env_var_ref(&reference), Some(name));
        }
        for name in [
            "", "0", "1VAR", "A-B", "A.B", "A=B", " A", "A ", "A\n", "A\0", "é", "Xé", "VAR:-x",
        ] {
            assert!(!is_valid_env_var_name(name), "{name:?}");
            assert_eq!(parse_env_var_ref(&format!("${{{name}}}")), None, "{name:?}");
        }
    }

    #[test]
    fn env_references_must_match_the_entire_input() {
        for reference in [
            "",
            "NAME",
            "$NAME",
            "{NAME}",
            "${",
            "${NAME",
            "${NAME}}",
            "${${NAME}}",
            "${A}${B}",
            "x${A}",
            "${A}x",
            " ${A}",
            "${A} ",
            "${A}\n",
        ] {
            assert_eq!(parse_env_var_ref(reference), None, "{reference:?}");
        }
    }
}

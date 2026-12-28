//! Safe diagnostics for configuration parsing.
use std::{fmt, ops::Range};

use crate::ConfigLoadError;

/// Only offsets may cross the parser boundary: even its message can contain input.
pub struct TomlLocation(Option<Range<usize>>);

impl TomlLocation {
    /// Byte range reported by the parser when available.
    #[must_use]
    pub fn span(&self) -> Option<Range<usize>> {
        self.0.clone()
    }
}

impl From<toml::de::Error> for ConfigLoadError {
    fn from(error: toml::de::Error) -> Self {
        Self::ParseToml(TomlLocation(error.span()))
    }
}

impl fmt::Display for TomlLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(span) = &self.0 {
            write!(f, "at bytes {}..{}; ", span.start, span.end)?;
        }
        f.write_str("check TOML syntax, field names and value types")
    }
}

impl fmt::Debug for TomlLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EnvOverrides, PortPolicy, load_config_from_str};
    use std::error::Error;

    fn load(line: &str) -> Result<(), ConfigLoadError> {
        let raw = format!(
            "[[providers]]\nid='mock'\nkind='openai_compatible'\ndefault_model='test'\n{line}\n"
        );
        load_config_from_str(
            Some(&raw),
            &EnvOverrides::default(),
            PortPolicy::RequireExplicitPort,
        )
        .map(drop)
    }

    #[test]
    fn parser_drops_source_text_and_error_chain() {
        let url = "https://example.com/?tenant=private_marker";
        for line in [
            format!("base_url='{url}"),
            format!("base_url='{url}'\nbase_url='{url}'"),
            format!("base_uri='{url}'"),
            format!("base_url=['{url}']"),
        ] {
            let error = load(&line).unwrap_err();
            assert!(
                matches!(&error, ConfigLoadError::ParseToml(location) if location.span().is_some())
            );
            assert!(error.source().is_none());
            assert!(!format!("{error} {error:?}").contains("private_marker"));
        }
    }

    #[test]
    fn fragment_reason_survives_without_query() {
        for suffix in ["#", "#section"] {
            let error = load(&format!(
                "base_url='https://example.com/?tenant=private_marker{suffix}'"
            ))
            .unwrap_err();
            assert!(error.to_string().contains("fragment"), "{error}");
            assert!(!format!("{error} {error:?}").contains("private_marker"));
        }
        load("base_url='https://example.com/?tenant=demo%23'").unwrap();
    }
}

//! AEAD secret envelope sealing (`aster_forge_crypto`) and `${ENV_VAR}` dual-track resolution.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aster_forge_crypto::{CryptoError, MasterKey, MasterKeyProblem, SecretContext, SecretSealer};
use solen_core::ports::SecretValue;
use thiserror::Error;

use crate::lock::restrict_file_permissions_0600;

/// Environment variable supplying the validated master key when external key management is used.
pub const ENV_MASTER_KEY: &str = "SOLEN_MASTER_KEY";
/// Default master key file stored with `0600` permissions under `<data_dir>`.
pub const MASTER_KEY_FILENAME: &str = "master.key";
/// Stable HKDF info context for Solen secret envelopes (changing it invalidates existing rows).
const SECRETS_CONTEXT: SecretContext = SecretContext::new("solen:secrets:v1");

/// Errors raised while initializing master keys or sealing/opening AEAD secret envelopes.
#[derive(Debug, Error)]
pub enum SecretEnvelopeError {
    /// Configured master key failed strength or format validation (never echoes key material).
    #[error("invalid master key: {0}")]
    InvalidMasterKey(#[from] MasterKeyProblem),
    /// Reading or persisting the `0600` master key file failed.
    #[error("failed to access master key file '{path}': {source}")]
    KeyFileIo {
        /// Key file path.
        path: PathBuf,
        /// Underlying IO error.
        #[source]
        source: io::Error,
    },
    /// Invalid secret name or `${ENV_VAR}` syntax.
    #[error("invalid secret reference: {detail}")]
    InvalidSecretRef {
        /// Safe diagnostic detail without revealing values.
        detail: String,
    },
    /// AEAD sealing or authentication failed.
    #[error("secret envelope cryptographic failure: {0}")]
    Crypto(#[from] CryptoError),
    /// Decrypted secret bytes were not valid UTF-8.
    #[error("decrypted secret payload is not valid UTF-8")]
    InvalidUtf8,
}

/// Strategy used to obtain or provision the Solen AEAD [`MasterKey`].
#[derive(Clone, Default)]
pub enum MasterKeySource {
    /// Reads `SOLEN_MASTER_KEY` from process environment, falling back to `<data_dir>/master.key`
    /// (auto-generating a strong 64-hex key with `0600` permissions if neither exists).
    #[default]
    EnvOrKeyFile,
    /// Uses an explicit pre-validated [`MasterKey`] (never touches environment or key files).
    Explicit(MasterKey),
}

impl std::fmt::Debug for MasterKeySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EnvOrKeyFile => f.write_str("MasterKeySource::EnvOrKeyFile"),
            Self::Explicit(_) => f.write_str("MasterKeySource::Explicit(<redacted>)"),
        }
    }
}

/// Environment lookup callback supporting deterministic unit tests without mutating global env.
pub type EnvLookupFn = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// AEAD envelope sealer paired with `${ENV_VAR}` resolution.
#[derive(Clone)]
pub struct SecretCipher {
    sealer: SecretSealer,
    env_lookup: EnvLookupFn,
}

impl std::fmt::Debug for SecretCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretCipher")
            .field("sealer", &self.sealer)
            .finish_non_exhaustive()
    }
}

impl SecretCipher {
    /// Initializes a [`SecretCipher`] from [`MasterKeySource`] and `data_dir`.
    ///
    /// # Errors
    /// Returns [`SecretEnvelopeError`] if the configured key is weak/malformed or key-file IO fails.
    pub fn initialize(
        data_dir: &Path,
        source: &MasterKeySource,
        env_lookup: Option<EnvLookupFn>,
    ) -> Result<Self, SecretEnvelopeError> {
        let lookup = env_lookup.unwrap_or_else(process_env_lookup);
        let master_key = match source {
            MasterKeySource::Explicit(key) => key.clone(),
            MasterKeySource::EnvOrKeyFile => resolve_or_create_master_key(data_dir, &*lookup)?,
        };
        Ok(Self {
            sealer: SecretSealer::new(SECRETS_CONTEXT, master_key),
            env_lookup: lookup,
        })
    }

    /// Creates a test-friendly [`EnvLookupFn`] backed by an in-memory map.
    #[must_use]
    pub fn map_env_lookup(entries: BTreeMap<String, String>) -> EnvLookupFn {
        Arc::new(move |key: &str| entries.get(key).cloned())
    }

    /// Parses a `${ENV_VAR}` reference when present, returning `Ok(Some(var_name))`, `Ok(None)`
    /// for a database secret name, or `Err` on malformed `${...}` syntax.
    ///
    /// # Errors
    /// Returns [`SecretEnvelopeError::InvalidSecretRef`] when `${...}` syntax is malformed.
    pub fn parse_env_reference(secret_ref: &str) -> Result<Option<&str>, SecretEnvelopeError> {
        let trimmed = secret_ref.trim();
        if trimmed.is_empty() {
            return Err(SecretEnvelopeError::InvalidSecretRef {
                detail: "secret reference must not be empty".to_owned(),
            });
        }
        if let Some(rest) = trimmed.strip_prefix("${") {
            let Some(var_name) = rest.strip_suffix('}') else {
                return Err(SecretEnvelopeError::InvalidSecretRef {
                    detail: "unterminated '${...}' environment variable reference".to_owned(),
                });
            };
            if !is_valid_env_var_name(var_name) {
                return Err(SecretEnvelopeError::InvalidSecretRef {
                    detail: "environment variable name must match [A-Za-z_][A-Za-z0-9_]*"
                        .to_owned(),
                });
            }
            return Ok(Some(var_name));
        }
        Ok(None)
    }

    /// Resolves an environment variable reference directly using the configured env lookup.
    #[must_use]
    pub fn lookup_env(&self, var_name: &str) -> Option<SecretValue> {
        (self.env_lookup)(var_name)
            .filter(|val| !val.is_empty())
            .map(SecretValue::new)
    }

    /// Validates a database secret name.
    ///
    /// # Errors
    /// Returns [`SecretEnvelopeError::InvalidSecretRef`] when blank, oversized, or containing control chars.
    pub fn validate_secret_name(name: &str) -> Result<&str, SecretEnvelopeError> {
        let trimmed = name.trim();
        if trimmed.is_empty() || trimmed.len() != name.len() || trimmed.len() > 128 {
            return Err(SecretEnvelopeError::InvalidSecretRef {
                detail: "secret name must be 1..=128 trimmed characters".to_owned(),
            });
        }
        if trimmed.chars().any(char::is_control) || trimmed.starts_with("${") {
            return Err(SecretEnvelopeError::InvalidSecretRef {
                detail: "secret name contains disallowed characters".to_owned(),
            });
        }
        Ok(trimmed)
    }

    /// Seals a secret value bound to its canonical `name` as AEAD additional authenticated data.
    ///
    /// # Errors
    /// Returns [`SecretEnvelopeError`] on invalid name or cryptographic failure.
    pub fn seal(&self, name: &str, value: &SecretValue) -> Result<String, SecretEnvelopeError> {
        let valid_name = Self::validate_secret_name(name)?;
        let aad = format!("solen:secret:{valid_name}");
        Ok(self
            .sealer
            .seal(aad.as_bytes(), value.expose().as_bytes())?)
    }

    /// Opens a sealed envelope bound to `name` and returns an opaque [`SecretValue`].
    ///
    /// # Errors
    /// Returns [`SecretEnvelopeError`] on authentication, format, or UTF-8 failure.
    pub fn open(&self, name: &str, envelope: &str) -> Result<SecretValue, SecretEnvelopeError> {
        let valid_name = Self::validate_secret_name(name)?;
        let aad = format!("solen:secret:{valid_name}");
        let opened = self.sealer.open(aad.as_bytes(), envelope)?;
        let text = String::from_utf8(opened.plaintext().to_vec())
            .map_err(|_utf8_err| SecretEnvelopeError::InvalidUtf8)?;
        Ok(SecretValue::new(text))
    }
}

fn process_env_lookup() -> EnvLookupFn {
    Arc::new(|key: &str| std::env::var(key).ok())
}

fn resolve_or_create_master_key(
    data_dir: &Path,
    env_lookup: &(dyn Fn(&str) -> Option<String> + Send + Sync),
) -> Result<MasterKey, SecretEnvelopeError> {
    if let Some(raw_env) = env_lookup(ENV_MASTER_KEY) {
        return Ok(MasterKey::new(raw_env)?);
    }

    let key_path = data_dir.join(MASTER_KEY_FILENAME);
    if key_path.exists() {
        let content = std::fs::read_to_string(&key_path).map_err(|source| {
            SecretEnvelopeError::KeyFileIo {
                path: key_path.clone(),
                source,
            }
        })?;
        restrict_file_permissions_0600(&key_path).map_err(|source| {
            SecretEnvelopeError::KeyFileIo {
                path: key_path.clone(),
                source,
            }
        })?;
        return Ok(MasterKey::new(content)?);
    }

    std::fs::create_dir_all(data_dir).map_err(|source| SecretEnvelopeError::KeyFileIo {
        path: data_dir.to_path_buf(),
        source,
    })?;
    let generated = MasterKey::generate();
    // Write exclusively (`create_new`) so concurrent processes cannot silently clobber a master key.
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&key_path)
        .map_err(|source| SecretEnvelopeError::KeyFileIo {
            path: key_path.clone(),
            source,
        })?;
    io::Write::write_all(&mut file, generated.expose_secret().as_bytes()).map_err(|source| {
        SecretEnvelopeError::KeyFileIo {
            path: key_path.clone(),
            source,
        }
    })?;
    file.sync_all()
        .map_err(|source| SecretEnvelopeError::KeyFileIo {
            path: key_path.clone(),
            source,
        })?;
    restrict_file_permissions_0600(&key_path).map_err(|source| SecretEnvelopeError::KeyFileIo {
        path: key_path,
        source,
    })?;
    Ok(generated)
}

fn is_valid_env_var_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Resolves a configuration secret reference that uses `${ENV_VAR}` syntax against the given lookup.
///
/// # Errors
/// Returns [`SecretEnvelopeError::InvalidSecretRef`] when `${...}` syntax is malformed.
pub fn resolve_env_secret_ref(
    secret_ref: &str,
    env_lookup: &(dyn Fn(&str) -> Option<String> + Send + Sync),
) -> Result<Option<SecretValue>, SecretEnvelopeError> {
    let Some(var_name) = SecretCipher::parse_env_reference(secret_ref)? else {
        return Ok(None);
    };
    Ok(env_lookup(var_name)
        .filter(|value| !value.is_empty())
        .map(SecretValue::new))
}

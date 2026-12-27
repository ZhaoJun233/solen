//! AEAD secret envelope sealing (`aster_forge_crypto`) and `${ENV_VAR}` dual-track resolution.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aster_forge_crypto::{CryptoError, MasterKey, MasterKeyProblem, SecretContext, SecretSealer};
use solen_core::config::parse_env_var_ref;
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
    /// AEAD sealing failed.
    #[error("secret envelope cryptographic failure: {0}")]
    Crypto(#[from] CryptoError),
    /// Envelope authentication/decryption failed; the hint names the key sources to verify.
    #[error(
        "failed to decrypt secret envelope ({source}); check that SOLEN_MASTER_KEY or master.key belongs to this data directory"
    )]
    EnvelopeDecrypt {
        /// Underlying cryptographic failure (never contains key material).
        #[source]
        source: CryptoError,
    },
    /// Decrypted secret bytes were not valid UTF-8.
    #[error("decrypted secret payload is not valid UTF-8")]
    InvalidUtf8,
    /// Existing database without any master key: refuse to mint a replacement key.
    #[error(
        "data directory '{data_dir}' already contains a database but no master key is available; restore the original master.key or set the original SOLEN_MASTER_KEY (refusing to generate a new key for existing data)"
    )]
    MissingMasterKeyForExistingDatabase {
        /// Data directory containing the existing database.
        data_dir: PathBuf,
    },
    /// Existing encrypted rows do not decrypt under the configured master key.
    #[error(
        "existing encrypted secrets cannot be decrypted with the current master key; restore the original SOLEN_MASTER_KEY or master.key belonging to this data directory"
    )]
    ExistingSecretKeyMismatch {
        /// Underlying AEAD authentication failure (never contains key material).
        #[source]
        source: CryptoError,
    },
}

/// Strategy used to obtain or provision the Solen AEAD [`MasterKey`].
#[derive(Clone, Default)]
pub enum MasterKeySource {
    /// Reads `SOLEN_MASTER_KEY` from process environment, falling back to `<data_dir>/master.key`
    /// (auto-generating a strong 64-hex key with `0600` permissions only for a brand-new data
    /// directory; an existing `solen.db` without its original key fails closed).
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
            MasterKeySource::EnvOrKeyFile => {
                let dir = crate::store::paths::data_dir(data_dir).map_err(|source| {
                    SecretEnvelopeError::KeyFileIo {
                        path: data_dir.to_owned(),
                        source,
                    }
                })?;
                resolve_or_create_master_key(&dir, &*lookup)?
            }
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
        let parsed = parse_env_var_ref(trimmed);
        if parsed.is_none() && trimmed.starts_with("${") {
            return Err(SecretEnvelopeError::InvalidSecretRef {
                detail: "expected '${NAME}' with NAME matching [A-Za-z_][A-Za-z0-9_]*".to_owned(),
            });
        }
        Ok(parsed)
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
        let opened = self
            .sealer
            .open(aad.as_bytes(), envelope)
            .map_err(|source| SecretEnvelopeError::EnvelopeDecrypt { source })?;
        let text = String::from_utf8(opened.plaintext().to_vec())
            .map_err(|_utf8_err| SecretEnvelopeError::InvalidUtf8)?;
        Ok(SecretValue::new(text))
    }

    /// Verifies an existing stored envelope authenticates under this cipher's master key without
    /// retaining plaintext, so a mismatched key fails closed at storage open time.
    pub(crate) fn verify_existing_envelope(
        &self,
        name: &str,
        envelope: &str,
    ) -> Result<(), SecretEnvelopeError> {
        let valid_name = Self::validate_secret_name(name)?;
        let aad = format!("solen:secret:{valid_name}");
        self.sealer
            .open(aad.as_bytes(), envelope)
            .map(|_opened| ())
            .map_err(|source| SecretEnvelopeError::ExistingSecretKeyMismatch { source })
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

    // An existing database owns its original key: never mint a new key over existing data.
    if data_dir.join(solen_core::DATABASE_FILENAME).exists() {
        return Err(SecretEnvelopeError::MissingMasterKeyForExistingDatabase {
            data_dir: data_dir.to_path_buf(),
        });
    }

    create_private_dir_all(data_dir).map_err(|source| SecretEnvelopeError::KeyFileIo {
        path: data_dir.to_path_buf(),
        source,
    })?;
    let generated = MasterKey::generate();
    // Only a brand-new data directory reaches this branch; log it without key material so
    // operators notice the new key belongs exclusively to this data directory.
    aster_forge_logging::warn!(
        key_path = %key_path.display(),
        "generated a new master.key; back it up and keep it paired with this data directory"
    );
    // Write exclusively (`create_new`) with `0600` applied at creation so no lax-permission
    // window exists and concurrent processes cannot silently clobber a master key.
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options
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

/// Creates `data_dir` (and missing parents) with owner-only `0700` mode from the moment each
/// directory is created on Unix, avoiding a permissive creation window before `set_permissions`.
fn create_private_dir_all(data_dir: &Path) -> io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(data_dir)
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use aster_forge_crypto::MasterKey;
    use solen_core::ports::SecretValue;
    use tempfile::TempDir;

    use super::{
        ENV_MASTER_KEY, EnvLookupFn, MASTER_KEY_FILENAME, MasterKeySource, SecretCipher,
        SecretEnvelopeError,
    };

    fn empty_env() -> EnvLookupFn {
        SecretCipher::map_env_lookup(BTreeMap::new())
    }

    #[test]
    fn env_reference_trims_outer_whitespace_and_distinguishes_database_keys() {
        assert_eq!(
            SecretCipher::parse_env_reference(" \t${_Mixed_09}\r\n").expect("reference"),
            Some("_Mixed_09")
        );
        assert_eq!(
            SecretCipher::parse_env_reference("api_key").expect("database key"),
            None
        );
        let value = super::resolve_env_secret_ref(" ${_Mixed_09} ", &|name| {
            (name == "_Mixed_09").then(|| "synthetic-value".to_owned())
        })
        .expect("valid reference")
        .expect("lookup");
        assert_eq!(value.expose(), "synthetic-value");
    }

    #[test]
    fn malformed_env_references_never_fall_back_to_database_keys() {
        for invalid in [
            " \t",
            "${",
            "${A",
            "${}",
            "${1A}",
            "${A-B}",
            "${Ä}",
            "${ A}",
            "${A }",
            "${A}extra",
            "${A}${B}",
            " \t${A:-fallback}\n",
        ] {
            assert!(matches!(
                SecretCipher::parse_env_reference(invalid),
                Err(SecretEnvelopeError::InvalidSecretRef { .. })
            ));
        }
    }

    #[test]
    fn first_initialize_generates_master_key_file_and_reuses_it() {
        let root = TempDir::new().expect("tempdir");
        let data_dir = root.path().join("fresh-data");
        let first =
            SecretCipher::initialize(&data_dir, &MasterKeySource::EnvOrKeyFile, Some(empty_env()))
                .expect("first init");
        let key_path = data_dir.join(MASTER_KEY_FILENAME);
        assert!(key_path.is_file(), "master.key must be generated");
        let key_material = std::fs::read_to_string(&key_path).expect("read generated key");
        assert!(!key_material.trim().is_empty());
        assert_eq!(std::fs::read_dir(&data_dir).expect("entries").count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&key_path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let sealed = first
            .seal("api_key", &SecretValue::new("synthetic-secret-10001"))
            .expect("seal");
        let second =
            SecretCipher::initialize(&data_dir, &MasterKeySource::EnvOrKeyFile, Some(empty_env()))
                .expect("second init");
        assert_eq!(
            second.open("api_key", &sealed).expect("reopen").expose(),
            "synthetic-secret-10001"
        );
        assert_eq!(
            std::fs::read_to_string(&key_path).expect("reread key"),
            key_material
        );
    }

    #[test]
    fn env_master_key_takes_precedence_without_creating_key_file() {
        let root = TempDir::new().expect("tempdir");
        let data_dir = root.path().join("env-data");
        let mut env = BTreeMap::new();
        env.insert(
            ENV_MASTER_KEY.to_owned(),
            "solen-synthetic-master-key-10001-abcdef0123456789".to_owned(),
        );
        let cipher = SecretCipher::initialize(
            &data_dir,
            &MasterKeySource::EnvOrKeyFile,
            Some(SecretCipher::map_env_lookup(env)),
        )
        .expect("env init");
        let sealed = cipher
            .seal("api_key", &SecretValue::new("synthetic-secret-10001"))
            .expect("seal");
        assert_eq!(
            cipher.open("api_key", &sealed).expect("open").expose(),
            "synthetic-secret-10001"
        );
        assert!(!data_dir.join(MASTER_KEY_FILENAME).exists());
        assert!(!data_dir.exists());
    }

    #[test]
    fn existing_database_without_master_key_refuses_to_generate_new_key() {
        let root = TempDir::new().expect("tempdir");
        let data_dir = root.path().join("existing-db");
        std::fs::create_dir_all(&data_dir).expect("create data dir");
        let database_path = data_dir.join(solen_core::DATABASE_FILENAME);
        let marker = b"synthetic existing database placeholder";
        std::fs::write(&database_path, marker).expect("write database marker");

        let error =
            SecretCipher::initialize(&data_dir, &MasterKeySource::EnvOrKeyFile, Some(empty_env()))
                .expect_err("existing database without key must fail closed");
        assert!(matches!(
            error,
            SecretEnvelopeError::MissingMasterKeyForExistingDatabase { .. }
        ));
        let message = error.to_string();
        assert!(message.contains("SOLEN_MASTER_KEY"), "message: {message}");
        assert!(message.contains("master.key"), "message: {message}");
        assert!(
            !data_dir.join(MASTER_KEY_FILENAME).exists(),
            "refusal must not generate a new master.key"
        );
        assert_eq!(
            std::fs::read(&database_path).expect("reread database marker"),
            marker
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_creation_applies_private_directory_and_key_modes_immediately() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = TempDir::new().expect("tempdir");
        let data_dir = root.path().join("private-data");
        let _cipher =
            SecretCipher::initialize(&data_dir, &MasterKeySource::EnvOrKeyFile, Some(empty_env()))
                .expect("init");
        let dir_mode = std::fs::metadata(&data_dir)
            .expect("dir metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        let key_mode = std::fs::metadata(data_dir.join(MASTER_KEY_FILENAME))
            .expect("key metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(key_mode, 0o600);
    }

    #[test]
    fn decrypt_failure_hints_key_sources_without_leaking_material() {
        let root = TempDir::new().expect("tempdir");
        let data_dir = root.path().join("data");
        let primary_key_text = "solen-synthetic-master-key-10001-aaaaaaaaaaaaaaaa";
        let secondary_key_text = "solen-synthetic-master-key-10001-bbbbbbbbbbbbbbbb";
        let key_a = MasterKey::new(primary_key_text).expect("key a");
        let key_b = MasterKey::new(secondary_key_text).expect("key b");
        let cipher_a = SecretCipher::initialize(
            &data_dir,
            &MasterKeySource::Explicit(key_a),
            Some(empty_env()),
        )
        .expect("cipher a");
        let envelope = cipher_a
            .seal("api_key", &SecretValue::new("synthetic-secret-10001"))
            .expect("seal");
        let cipher_b = SecretCipher::initialize(
            &data_dir,
            &MasterKeySource::Explicit(key_b),
            Some(empty_env()),
        )
        .expect("cipher b");

        let error = cipher_b
            .open("api_key", &envelope)
            .expect_err("wrong key must fail");
        assert!(matches!(error, SecretEnvelopeError::EnvelopeDecrypt { .. }));
        let message = error.to_string();
        assert!(message.contains("SOLEN_MASTER_KEY"), "message: {message}");
        assert!(message.contains("master.key"), "message: {message}");
        assert!(!message.contains(primary_key_text));
        assert!(!message.contains(secondary_key_text));
        assert!(!message.contains("aaaaaaaaaaaaaaaa"));
        assert!(!message.contains("bbbbbbbbbbbbbbbb"));
        assert!(!format!("{error:?}").contains(secondary_key_text));

        let wrong_name_error = cipher_a
            .open("other_key", &envelope)
            .expect_err("wrong AAD must fail");
        let wrong_name_message = wrong_name_error.to_string();
        assert!(wrong_name_message.contains("SOLEN_MASTER_KEY"));
        assert!(wrong_name_message.contains("master.key"));
        assert!(!wrong_name_message.contains(primary_key_text));
    }
}

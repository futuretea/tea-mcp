use crate::cli::args::{CredentialStoreChoice, EncryptedKeySource};
use crate::error::{AppError, RedactedSecret};
use crate::paths::AppPaths;
use crate::storage::{acquire_exclusive_lock, atomic_write_bytes};
use argon2::Argon2;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const VAULT_AAD: &[u8] = b"tea-mcp-credentials-v1";
const KEYCHAIN_UNAVAILABLE_HINT: &str = "OS keychain unavailable; refusing silent plaintext fallback. Opt in explicitly with `TEA_MCP_CREDENTIAL_STORE=encrypted-file` and `TEA_MCP_STORE_PASSPHRASE` (or `TEA_MCP_STORE_KEY_FILE`), or unlock your system keyring daemon.";

/// Session-scoped secret payload stored under `session:<name>` slot in CredentialBackend.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SessionSecretBundle {
    pub headers: BTreeMap<String, RedactedSecret>,
    pub stdio_env: BTreeMap<String, RedactedSecret>,
    pub proxy_bearer_token: Option<RedactedSecret>,
}

impl SessionSecretBundle {
    pub fn is_empty(&self) -> bool {
        self.headers.is_empty() && self.stdio_env.is_empty() && self.proxy_bearer_token.is_none()
    }
}

pub trait CredentialBackend: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn get_secret(&self, slot: &str) -> Result<Option<RedactedSecret>, AppError>;
    fn set_secret(&self, slot: &str, value: &RedactedSecret) -> Result<(), AppError>;
    fn delete_secret(&self, slot: &str) -> Result<(), AppError>;
}

pub struct KeychainBackend {
    pub service: String,
    simulated_error: Option<String>,
}

impl KeychainBackend {
    pub fn new() -> Self {
        Self {
            service: "tea-mcp".into(),
            simulated_error: None,
        }
    }

    pub fn with_simulated_unavailable(reason: impl Into<String>) -> Self {
        Self {
            service: "tea-mcp".into(),
            simulated_error: Some(reason.into()),
        }
    }

    fn unavailable_error(&self, detail: impl std::fmt::Display) -> AppError {
        AppError::auth(
            format!(
                "OS keychain is unavailable ({detail}); refusing to silently fall back to plaintext storage."
            ),
            Some(KEYCHAIN_UNAVAILABLE_HINT.into()),
        )
    }

    fn entry(&self, slot: &str) -> Result<keyring::Entry, AppError> {
        if let Some(reason) = &self.simulated_error {
            return Err(self.unavailable_error(reason));
        }
        keyring::Entry::new(&self.service, slot).map_err(|e| self.unavailable_error(e))
    }
}

impl Default for KeychainBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl CredentialBackend for KeychainBackend {
    fn backend_name(&self) -> &'static str {
        "keychain"
    }

    fn get_secret(&self, slot: &str) -> Result<Option<RedactedSecret>, AppError> {
        let entry = self.entry(slot)?;
        match entry.get_password() {
            Ok(pw) => Ok(Some(RedactedSecret::new(pw))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(self.unavailable_error(e)),
        }
    }

    fn set_secret(&self, slot: &str, value: &RedactedSecret) -> Result<(), AppError> {
        let entry = self.entry(slot)?;
        entry
            .set_password(value.expose())
            .map_err(|e| self.unavailable_error(e))
    }

    fn delete_secret(&self, slot: &str) -> Result<(), AppError> {
        let entry = self.entry(slot)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(self.unavailable_error(e)),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct EncryptedVaultEnvelope {
    version: u8,
    kdf: String,
    salt_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

pub struct EncryptedFileBackend {
    pub paths: AppPaths,
    key_source: EncryptedKeySource,
}

impl EncryptedFileBackend {
    pub fn new(paths: AppPaths, key_source: EncryptedKeySource) -> Self {
        Self { paths, key_source }
    }

    fn resolve_key_material(&self) -> Result<Vec<u8>, AppError> {
        match &self.key_source {
            EncryptedKeySource::Passphrase(secret) => Ok(secret.expose().as_bytes().to_vec()),
            EncryptedKeySource::KeyFile(path) => {
                let bytes = std::fs::read(path).map_err(|e| {
                    AppError::auth(
                        format!(
                            "Failed to read `TEA_MCP_STORE_KEY_FILE` `{}`: {e}",
                            path.display()
                        ),
                        Some("Verify the key file exists and is readable.".into()),
                    )
                })?;
                if bytes.is_empty() {
                    return Err(AppError::auth(
                        format!("Key file `{}` is empty.", path.display()),
                        Some("Provide non-empty key material in `TEA_MCP_STORE_KEY_FILE`.".into()),
                    ));
                }
                Ok(bytes)
            }
        }
    }

    fn derive_key(&self, salt: &[u8]) -> Result<[u8; 32], AppError> {
        let material = self.resolve_key_material()?;
        let mut key = [0u8; 32];
        Argon2::default()
            .hash_password_into(&material, salt, &mut key)
            .map_err(|e| AppError::auth(format!("Key derivation failed: {e}"), None))?;
        Ok(key)
    }

    fn load_map_unlocked(&self) -> Result<BTreeMap<String, String>, AppError> {
        let path = self.paths.encrypted_credentials_file();
        let bytes = match std::fs::read(&path) {
            Ok(b) if b.is_empty() => return Ok(BTreeMap::new()),
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(e) => {
                return Err(AppError::auth(
                    format!("Failed to read encrypted store `{}`: {e}", path.display()),
                    None,
                ));
            }
        };

        let env: EncryptedVaultEnvelope = serde_json::from_slice(&bytes).map_err(|e| {
            AppError::auth(
                format!("Corrupted encrypted credential store: {e}"),
                Some(
                    "Verify `credentials.enc` integrity or recreate via `tea-mcp clean --auth`."
                        .into(),
                ),
            )
        })?;
        if env.version != 1 || env.kdf != "argon2id" {
            return Err(AppError::auth(
                format!(
                    "Unsupported encrypted credential store version `{}` or KDF `{}`.",
                    env.version, env.kdf
                ),
                Some("Upgrade `tea-mcp` or re-create the encrypted credential store.".into()),
            ));
        }
        let b64 = base64::engine::general_purpose::STANDARD;
        let salt = b64
            .decode(&env.salt_b64)
            .map_err(|_| AppError::auth("Invalid salt encoding in credential store.", None))?;
        let nonce_bytes = b64
            .decode(&env.nonce_b64)
            .map_err(|_| AppError::auth("Invalid nonce encoding in credential store.", None))?;
        let ciphertext = b64.decode(&env.ciphertext_b64).map_err(|_| {
            AppError::auth("Invalid ciphertext encoding in credential store.", None)
        })?;

        let nonce_arr: [u8; 12] = nonce_bytes
            .try_into()
            .map_err(|_| AppError::auth("Invalid nonce length in credential store.", None))?;

        let key = self.derive_key(&salt)?;
        let cipher = ChaCha20Poly1305::new_from_slice(&key)
            .map_err(|_| AppError::auth("Invalid cipher key length.", None))?;
        let nonce = Nonce::from(nonce_arr);
        let plaintext = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &ciphertext,
                    aad: VAULT_AAD,
                },
            )
            .map_err(|_| {
                AppError::auth(
                    "Failed to decrypt `credentials.enc` (wrong passphrase/key or tampered file).",
                    Some("Check `TEA_MCP_STORE_PASSPHRASE` or `TEA_MCP_STORE_KEY_FILE`.".into()),
                )
            })?;

        serde_json::from_slice(&plaintext).map_err(|e| {
            AppError::auth(format!("Corrupted decrypted credential payload: {e}"), None)
        })
    }

    fn save_map_unlocked(&self, map: &BTreeMap<String, String>) -> Result<(), AppError> {
        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 12];
        rand::rng().fill_bytes(&mut salt);
        rand::rng().fill_bytes(&mut nonce_bytes);

        let key = self.derive_key(&salt)?;
        let cipher = ChaCha20Poly1305::new_from_slice(&key)
            .map_err(|_| AppError::auth("Invalid cipher key length.", None))?;
        let plaintext = serde_json::to_vec(map).map_err(|e| {
            AppError::server(format!("Failed to serialize credential map: {e}"), None)
        })?;
        let nonce = Nonce::from(nonce_bytes);
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: &plaintext,
                    aad: VAULT_AAD,
                },
            )
            .map_err(|_| AppError::server("Failed to encrypt credential store.", None))?;

        let b64 = base64::engine::general_purpose::STANDARD;
        let env = EncryptedVaultEnvelope {
            version: 1,
            kdf: "argon2id".into(),
            salt_b64: b64.encode(salt),
            nonce_b64: b64.encode(nonce_bytes),
            ciphertext_b64: b64.encode(ciphertext),
        };
        let encoded = serde_json::to_vec_pretty(&env).map_err(|e| {
            AppError::server(format!("Failed to serialize vault envelope: {e}"), None)
        })?;
        atomic_write_bytes(&self.paths.encrypted_credentials_file(), &encoded, true)
    }
}

impl CredentialBackend for EncryptedFileBackend {
    fn backend_name(&self) -> &'static str {
        "encrypted-file"
    }

    fn get_secret(&self, slot: &str) -> Result<Option<RedactedSecret>, AppError> {
        let _lock = acquire_exclusive_lock(&self.paths.encrypted_credentials_lock_file())?;
        let map = self.load_map_unlocked()?;
        Ok(map.get(slot).map(RedactedSecret::new))
    }

    fn set_secret(&self, slot: &str, value: &RedactedSecret) -> Result<(), AppError> {
        let _lock = acquire_exclusive_lock(&self.paths.encrypted_credentials_lock_file())?;
        let mut map = self.load_map_unlocked()?;
        map.insert(slot.to_string(), value.expose().to_string());
        self.save_map_unlocked(&map)
    }

    fn delete_secret(&self, slot: &str) -> Result<(), AppError> {
        let _lock = acquire_exclusive_lock(&self.paths.encrypted_credentials_lock_file())?;
        let mut map = self.load_map_unlocked()?;
        if map.remove(slot).is_some() {
            self.save_map_unlocked(&map)?;
        }
        Ok(())
    }
}

pub fn build_credential_backend(
    paths: AppPaths,
    choice: &CredentialStoreChoice,
) -> Box<dyn CredentialBackend> {
    if std::env::var("TEA_MCP_FORCE_KEYCHAIN_UNAVAILABLE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
        && matches!(choice, CredentialStoreChoice::Keychain)
    {
        return Box::new(KeychainBackend::with_simulated_unavailable(
            "headless environment (simulated unavailable keychain)",
        ));
    }
    match choice {
        CredentialStoreChoice::Keychain => Box::new(KeychainBackend::new()),
        CredentialStoreChoice::EncryptedFile(key_source) => {
            Box::new(EncryptedFileBackend::new(paths, key_source.clone()))
        }
    }
}

/// Slot key helpers ensuring consistent naming between auth profiles and session secrets.
pub fn auth_slot(profile_key: &str) -> String {
    format!("auth:{profile_key}")
}

pub fn session_slot(session_name: &str) -> String {
    format!("session:{session_name}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn headless_missing_keychain_refuses_silent_fallback() {
        let backend = KeychainBackend::with_simulated_unavailable("NoStorageAccess: no dbus");
        let err = backend
            .set_secret("auth:default", &RedactedSecret::new("tok_secret_123"))
            .unwrap_err();
        assert_eq!(err.exit.as_u8(), 4);
        assert!(
            err.hint
                .as_deref()
                .unwrap_or("")
                .contains("TEA_MCP_CREDENTIAL_STORE=encrypted-file")
        );
    }

    #[test]
    fn encrypted_file_backend_encrypts_at_rest_and_rejects_wrong_passphrase() {
        let dir = TempDir::new().unwrap();
        let paths = AppPaths::resolve(Some(dir.path().to_path_buf()));
        let backend = EncryptedFileBackend::new(
            paths.clone(),
            EncryptedKeySource::Passphrase(RedactedSecret::new("correct-horse-battery")),
        );
        backend
            .set_secret("auth:work", &RedactedSecret::new("oauth_tok_super_secret"))
            .unwrap();

        let vault_path = paths.encrypted_credentials_file();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&vault_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "credentials.enc must enforce 0600 permissions");
        }
        let raw_bytes = std::fs::read(&vault_path).unwrap();
        let raw_str = String::from_utf8_lossy(&raw_bytes);
        assert!(!raw_str.contains("oauth_tok_super_secret"));

        let loaded = backend.get_secret("auth:work").unwrap().unwrap();
        assert_eq!(loaded.expose(), "oauth_tok_super_secret");

        let wrong = EncryptedFileBackend::new(
            paths.clone(),
            EncryptedKeySource::Passphrase(RedactedSecret::new("wrong-passphrase")),
        );
        let err = wrong.get_secret("auth:work").unwrap_err();
        assert_eq!(err.exit.as_u8(), 4);

        backend.delete_secret("auth:work").unwrap();
        assert!(backend.get_secret("auth:work").unwrap().is_none());
    }

    #[test]
    fn encrypted_file_key_file_roundtrip_and_missing_or_empty_key_file_errors() {
        let dir = TempDir::new().unwrap();
        let paths = AppPaths::resolve(Some(dir.path().to_path_buf()));

        let valid_key = dir.path().join("vault.key");
        std::fs::write(&valid_key, b"random-key-material-32-bytes-ok!").unwrap();
        let backend =
            EncryptedFileBackend::new(paths.clone(), EncryptedKeySource::KeyFile(valid_key));
        backend
            .set_secret("auth:kf", &RedactedSecret::new("kf_secret_val"))
            .unwrap();
        let loaded = backend.get_secret("auth:kf").unwrap().unwrap();
        assert_eq!(loaded.expose(), "kf_secret_val");

        let missing = EncryptedFileBackend::new(
            paths.clone(),
            EncryptedKeySource::KeyFile(dir.path().join("does-not-exist.key")),
        );
        assert_eq!(missing.get_secret("auth:kf").unwrap_err().exit.as_u8(), 4);

        let empty_key = dir.path().join("empty.key");
        std::fs::write(&empty_key, b"").unwrap();
        let empty_backend =
            EncryptedFileBackend::new(paths, EncryptedKeySource::KeyFile(empty_key));
        assert_eq!(
            empty_backend
                .get_secret("auth:kf")
                .unwrap_err()
                .exit
                .as_u8(),
            4
        );
    }

    #[test]
    fn encrypted_file_vault_rejects_bad_version_bad_kdf_and_tampered_ciphertext() {
        let dir = TempDir::new().unwrap();
        let paths = AppPaths::resolve(Some(dir.path().to_path_buf()));
        let backend = EncryptedFileBackend::new(
            paths.clone(),
            EncryptedKeySource::Passphrase(RedactedSecret::new("header-check-pass")),
        );
        backend
            .set_secret("auth:hdr", &RedactedSecret::new("secret-hdr"))
            .unwrap();

        let vault_path = paths.encrypted_credentials_file();
        let orig_bytes = std::fs::read(&vault_path).unwrap();
        let orig_val: serde_json::Value = serde_json::from_slice(&orig_bytes).unwrap();

        // Unsupported version
        let mut bad_ver = orig_val.clone();
        bad_ver["version"] = serde_json::json!(2);
        std::fs::write(&vault_path, serde_json::to_vec(&bad_ver).unwrap()).unwrap();
        assert_eq!(backend.get_secret("auth:hdr").unwrap_err().exit.as_u8(), 4);

        // Unsupported KDF
        let mut bad_kdf = orig_val.clone();
        bad_kdf["kdf"] = serde_json::json!("plaintext");
        std::fs::write(&vault_path, serde_json::to_vec(&bad_kdf).unwrap()).unwrap();
        assert_eq!(backend.get_secret("auth:hdr").unwrap_err().exit.as_u8(), 4);

        // Tampered ciphertext (flip one byte)
        let mut tampered = orig_val;
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut ct = b64
            .decode(tampered["ciphertext_b64"].as_str().unwrap())
            .unwrap();
        ct[0] ^= 0xFF;
        tampered["ciphertext_b64"] = serde_json::json!(b64.encode(ct));
        std::fs::write(&vault_path, serde_json::to_vec(&tampered).unwrap()).unwrap();
        assert_eq!(backend.get_secret("auth:hdr").unwrap_err().exit.as_u8(), 4);
    }
}

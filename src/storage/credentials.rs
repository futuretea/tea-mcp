use crate::cli::args::{CredentialStoreChoice, EncryptedKeySource};
use crate::error::{AppError, RedactedSecret};
use crate::paths::AppPaths;
use crate::storage::acquire_exclusive_lock;
use crate::storage::vault::{
    VaultSpec, load_vault_map, remove_vault_file, save_vault_map, vault_has_content,
};
use argon2::Argon2;
use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, RwLock};

const ENCRYPTED_VAULT_AAD: &[u8] = b"tea-mcp-credentials-v1";
const KEYCHAIN_VAULT_AAD: &[u8] = b"tea-mcp-keychain-vault-v1";
const KEYCHAIN_MASTER_KEY_ACCOUNT: &str = "vault-master-key-v1";
const KEYCHAIN_UNAVAILABLE_HINT: &str = "OS keychain unavailable; refusing silent plaintext fallback. Opt in explicitly with `TEA_MCP_CREDENTIAL_STORE=encrypted-file` and `TEA_MCP_STORE_PASSPHRASE` (or `TEA_MCP_STORE_KEY_FILE`), or unlock your system keyring daemon.";
const KEYCHAIN_MISSING_MASTER_KEY_HINT: &str = "Restore the `tea-mcp` (`vault-master-key-v1`) entry in your OS keychain, or reset local state with `tea-mcp clean --all --yes` and re-authenticate.";
const KEYCHAIN_CORRUPTED_MASTER_KEY_HINT: &str = "Delete or replace the corrupted `tea-mcp` (`vault-master-key-v1`) entry in your OS keychain, run `tea-mcp clean --all --yes` if resetting local state, and re-authenticate.";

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

trait MasterKeyProvider: Send + Sync {
    fn load_key(&self) -> Result<Option<RedactedSecret>, AppError>;
    fn save_key(&self, encoded: &RedactedSecret) -> Result<(), AppError>;
}

struct OsKeychainMasterKeyProvider {
    service: String,
    account: String,
    simulated_error: Option<String>,
}

impl OsKeychainMasterKeyProvider {
    fn new(service: impl Into<String>, simulated_error: Option<String>) -> Self {
        Self {
            service: service.into(),
            account: KEYCHAIN_MASTER_KEY_ACCOUNT.into(),
            simulated_error,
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

    fn entry(&self) -> Result<keyring::Entry, AppError> {
        if let Some(reason) = &self.simulated_error {
            return Err(self.unavailable_error(reason));
        }
        keyring::Entry::new(&self.service, &self.account).map_err(|e| self.unavailable_error(e))
    }
}

impl MasterKeyProvider for OsKeychainMasterKeyProvider {
    fn load_key(&self) -> Result<Option<RedactedSecret>, AppError> {
        let entry = self.entry()?;
        match entry.get_password() {
            Ok(pw) => Ok(Some(RedactedSecret::new(pw))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(self.unavailable_error(e)),
        }
    }

    fn save_key(&self, encoded: &RedactedSecret) -> Result<(), AppError> {
        let entry = self.entry()?;
        entry
            .set_password(encoded.expose())
            .map_err(|e| self.unavailable_error(e))
    }
}

pub struct KeychainBackend {
    pub paths: AppPaths,
    provider: Arc<dyn MasterKeyProvider>,
    cached_key: RwLock<Option<[u8; 32]>>,
}

impl KeychainBackend {
    pub fn new(paths: AppPaths) -> Self {
        Self::with_provider(
            paths,
            Arc::new(OsKeychainMasterKeyProvider::new("tea-mcp", None)),
        )
    }

    pub fn with_simulated_unavailable(paths: AppPaths, reason: impl Into<String>) -> Self {
        Self::with_provider(
            paths,
            Arc::new(OsKeychainMasterKeyProvider::new(
                "tea-mcp",
                Some(reason.into()),
            )),
        )
    }

    fn with_provider(paths: AppPaths, provider: Arc<dyn MasterKeyProvider>) -> Self {
        Self {
            paths,
            provider,
            cached_key: RwLock::new(None),
        }
    }

    fn vault_spec(path: &Path) -> VaultSpec<'_> {
        VaultSpec {
            path,
            expected_kdf: "keychain-raw-256",
            aad: KEYCHAIN_VAULT_AAD,
            corrupted_hint: "Verify `keychain-vault.enc` integrity or reset via `tea-mcp clean --all --yes`.",
            decrypt_err: "Failed to decrypt `keychain-vault.enc` (wrong keychain master key or tampered file).",
            decrypt_hint: KEYCHAIN_MISSING_MASTER_KEY_HINT,
        }
    }

    fn missing_master_key_error(&self) -> AppError {
        AppError::auth(
            format!(
                "OS keychain master key `{KEYCHAIN_MASTER_KEY_ACCOUNT}` is missing while `{}` exists; refusing to overwrite existing encrypted vault.",
                self.paths.keychain_vault_file().display()
            ),
            Some(KEYCHAIN_MISSING_MASTER_KEY_HINT.into()),
        )
    }

    fn decode_master_key(raw: &RedactedSecret) -> Result<[u8; 32], AppError> {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(raw.expose().trim())
            .map_err(|_| {
                AppError::auth(
                    format!("Corrupted OS keychain master key `{KEYCHAIN_MASTER_KEY_ACCOUNT}` (invalid base64)."),
                    Some(KEYCHAIN_CORRUPTED_MASTER_KEY_HINT.into()),
                )
            })?;
        bytes.try_into().map_err(|_| {
            AppError::auth(
                format!("Corrupted OS keychain master key `{KEYCHAIN_MASTER_KEY_ACCOUNT}` (expected 32 bytes)."),
                Some(KEYCHAIN_CORRUPTED_MASTER_KEY_HINT.into()),
            )
        })
    }

    fn read_cached_key(&self) -> Option<[u8; 32]> {
        *self.cached_key.read().unwrap_or_else(|e| e.into_inner())
    }

    fn cache_key(&self, key: [u8; 32]) {
        *self.cached_key.write().unwrap_or_else(|e| e.into_inner()) = Some(key);
    }

    fn load_or_probe_key(&self) -> Result<Option<[u8; 32]>, AppError> {
        if let Some(key) = self.read_cached_key() {
            return Ok(Some(key));
        }
        let Some(raw) = self.provider.load_key()? else {
            return Ok(None);
        };
        let key = Self::decode_master_key(&raw)?;
        self.cache_key(key);
        Ok(Some(key))
    }

    fn resolve_existing_key(&self, vault_path: &Path) -> Result<Option<[u8; 32]>, AppError> {
        if let Some(key) = self.load_or_probe_key()? {
            return Ok(Some(key));
        }
        if !vault_has_content(vault_path)? {
            return Ok(None);
        }
        // Re-probe once: a concurrent cold-start writer publishes the master key before the vault file.
        if let Some(key) = self.load_or_probe_key()? {
            return Ok(Some(key));
        }
        Err(self.missing_master_key_error())
    }

    fn ensure_key_under_lock(&self, vault_path: &Path) -> Result<[u8; 32], AppError> {
        if let Some(key) = self.load_or_probe_key()? {
            return Ok(key);
        }
        if vault_has_content(vault_path)? {
            if let Some(key) = self.load_or_probe_key()? {
                return Ok(key);
            }
            return Err(self.missing_master_key_error());
        }
        let mut key = [0u8; 32];
        rand::rng().fill_bytes(&mut key);
        let encoded = RedactedSecret::new(base64::engine::general_purpose::STANDARD.encode(key));
        self.provider.save_key(&encoded)?;
        self.cache_key(key);
        Ok(key)
    }
}

impl CredentialBackend for KeychainBackend {
    fn backend_name(&self) -> &'static str {
        "keychain"
    }

    fn get_secret(&self, slot: &str) -> Result<Option<RedactedSecret>, AppError> {
        let vault_path = self.paths.keychain_vault_file();
        let Some(key) = self.resolve_existing_key(&vault_path)? else {
            return Ok(None);
        };
        if !vault_has_content(&vault_path)? {
            return Ok(None);
        }
        let _lock = acquire_exclusive_lock(&self.paths.keychain_vault_lock_file())?;
        let spec = Self::vault_spec(&vault_path);
        let map = load_vault_map(&spec, |_| Ok(key))?;
        Ok(map.get(slot).map(RedactedSecret::new))
    }

    fn set_secret(&self, slot: &str, value: &RedactedSecret) -> Result<(), AppError> {
        let vault_path = self.paths.keychain_vault_file();
        let initial_key = self.resolve_existing_key(&vault_path)?;
        let _lock = acquire_exclusive_lock(&self.paths.keychain_vault_lock_file())?;
        let key = match initial_key {
            Some(k) => k,
            None => self.ensure_key_under_lock(&vault_path)?,
        };
        let spec = Self::vault_spec(&vault_path);
        let mut map = load_vault_map(&spec, |_| Ok(key))?;
        map.insert(slot.to_string(), value.expose().to_string());
        save_vault_map(&spec, &map, &key, &[])
    }

    fn delete_secret(&self, slot: &str) -> Result<(), AppError> {
        let vault_path = self.paths.keychain_vault_file();
        let Some(key) = self.resolve_existing_key(&vault_path)? else {
            return Ok(());
        };
        if !vault_has_content(&vault_path)? {
            return Ok(());
        }
        let _lock = acquire_exclusive_lock(&self.paths.keychain_vault_lock_file())?;
        let spec = Self::vault_spec(&vault_path);
        let mut map = load_vault_map(&spec, |_| Ok(key))?;
        if map.remove(slot).is_some() {
            if map.is_empty() {
                remove_vault_file(&vault_path)?;
            } else {
                save_vault_map(&spec, &map, &key, &[])?;
            }
        }
        Ok(())
    }
}

pub struct EncryptedFileBackend {
    pub paths: AppPaths,
    key_source: EncryptedKeySource,
}

impl EncryptedFileBackend {
    pub fn new(paths: AppPaths, key_source: EncryptedKeySource) -> Self {
        Self { paths, key_source }
    }

    fn vault_spec(path: &Path) -> VaultSpec<'_> {
        VaultSpec {
            path,
            expected_kdf: "argon2id",
            aad: ENCRYPTED_VAULT_AAD,
            corrupted_hint: "Verify `credentials.enc` integrity or recreate via `tea-mcp clean --auth`.",
            decrypt_err: "Failed to decrypt `credentials.enc` (wrong passphrase/key or tampered file).",
            decrypt_hint: "Check `TEA_MCP_STORE_PASSPHRASE` or `TEA_MCP_STORE_KEY_FILE`.",
        }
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
        let spec = Self::vault_spec(&path);
        load_vault_map(&spec, |salt| self.derive_key(salt))
    }

    fn save_map_unlocked(&self, map: &BTreeMap<String, String>) -> Result<(), AppError> {
        let mut salt = [0u8; 16];
        rand::rng().fill_bytes(&mut salt);
        let key = self.derive_key(&salt)?;
        let path = self.paths.encrypted_credentials_file();
        let spec = Self::vault_spec(&path);
        save_vault_map(&spec, map, &key, &salt)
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
            paths,
            "headless environment (simulated unavailable keychain)",
        ));
    }
    match choice {
        CredentialStoreChoice::Keychain => Box::new(KeychainBackend::new(paths)),
        CredentialStoreChoice::EncryptedFile(key_source) => {
            Box::new(EncryptedFileBackend::new(paths, key_source.clone()))
        }
    }
}

/// Remove the local keychain vault under the vault lock without touching the OS keychain master key.
pub fn remove_keychain_vault(paths: &AppPaths) -> Result<(), AppError> {
    let vault_path = paths.keychain_vault_file();
    match std::fs::symlink_metadata(&vault_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(AppError::server(
                format!(
                    "Failed to inspect encrypted store `{}`: {e}",
                    vault_path.display()
                ),
                None,
            ));
        }
        Ok(_) => {}
    }
    let _lock = acquire_exclusive_lock(&paths.keychain_vault_lock_file())?;
    remove_vault_file(&vault_path)
}

/// Slot key helpers ensuring consistent naming between auth profiles and session secrets.
pub fn auth_slot(profile_key: &str) -> String {
    format!("auth:{profile_key}")
}

pub fn session_slot(session_name: &str) -> String {
    format!("session:{session_name}")
}

#[cfg(test)]
#[path = "credentials_tests.rs"]
mod tests;

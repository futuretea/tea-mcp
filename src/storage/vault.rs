use crate::error::AppError;
use crate::storage::atomic_write_bytes;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Serialize, Deserialize)]
struct EncryptedVaultEnvelope {
    version: u8,
    kdf: String,
    #[serde(default)]
    salt_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

pub(crate) struct VaultSpec<'a> {
    pub path: &'a Path,
    pub expected_kdf: &'a str,
    pub aad: &'a [u8],
    pub corrupted_hint: &'a str,
    pub decrypt_err: &'a str,
    pub decrypt_hint: &'a str,
}

struct DecodedEnvelope {
    salt: Vec<u8>,
    nonce: [u8; 12],
    ciphertext: Vec<u8>,
}

fn is_windows_reparse_point(_meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn is_unsafe_vault_metadata(meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink() || !meta.is_file() || is_windows_reparse_point(meta)
}

fn inspect_vault_file(path: &Path) -> Result<Option<u64>, AppError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_unsafe_vault_metadata(&meta) {
                return Err(AppError::auth(
                    format!(
                        "Refusing non-regular file or symlink vault `{}`.",
                        path.display()
                    ),
                    Some("Remove the symlink or special file and re-authenticate.".into()),
                ));
            }
            Ok(Some(meta.len()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(AppError::auth(
            format!(
                "Failed to inspect encrypted store `{}`: {e}",
                path.display()
            ),
            None,
        )),
    }
}

fn decode_envelope(bytes: &[u8], spec: &VaultSpec<'_>) -> Result<DecodedEnvelope, AppError> {
    let env: EncryptedVaultEnvelope = serde_json::from_slice(bytes).map_err(|e| {
        AppError::auth(
            format!("Corrupted encrypted credential store: {e}"),
            Some(spec.corrupted_hint.to_string()),
        )
    })?;
    if env.version != 1 || env.kdf != spec.expected_kdf {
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
    let ciphertext = b64
        .decode(&env.ciphertext_b64)
        .map_err(|_| AppError::auth("Invalid ciphertext encoding in credential store.", None))?;
    let nonce: [u8; 12] = nonce_bytes
        .try_into()
        .map_err(|_| AppError::auth("Invalid nonce length in credential store.", None))?;

    Ok(DecodedEnvelope {
        salt,
        nonce,
        ciphertext,
    })
}

pub(crate) fn vault_has_content(path: &Path) -> Result<bool, AppError> {
    Ok(inspect_vault_file(path)?.is_some_and(|len| len > 0))
}

pub(crate) fn remove_vault_file(path: &Path) -> Result<(), AppError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(AppError::server(
            format!("Failed to remove encrypted store `{}`: {e}", path.display()),
            None,
        )),
    }
}

pub(crate) fn load_vault_map<F>(
    spec: &VaultSpec<'_>,
    resolve_key: F,
) -> Result<BTreeMap<String, String>, AppError>
where
    F: FnOnce(&[u8]) -> Result<[u8; 32], AppError>,
{
    match inspect_vault_file(spec.path)? {
        None | Some(0) => return Ok(BTreeMap::new()),
        Some(_) => {}
    }

    let bytes = match std::fs::read(spec.path) {
        Ok(b) if b.is_empty() => return Ok(BTreeMap::new()),
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => {
            return Err(AppError::auth(
                format!(
                    "Failed to read encrypted store `{}`: {e}",
                    spec.path.display()
                ),
                None,
            ));
        }
    };

    let decoded = decode_envelope(&bytes, spec)?;
    let key = resolve_key(&decoded.salt)?;
    let cipher = ChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| AppError::auth("Invalid cipher key length.", None))?;
    let nonce = Nonce::from(decoded.nonce);
    let plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &decoded.ciphertext,
                aad: spec.aad,
            },
        )
        .map_err(|_| AppError::auth(spec.decrypt_err, Some(spec.decrypt_hint.to_string())))?;

    serde_json::from_slice(&plaintext)
        .map_err(|e| AppError::auth(format!("Corrupted decrypted credential payload: {e}"), None))
}

pub(crate) fn save_vault_map(
    spec: &VaultSpec<'_>,
    map: &BTreeMap<String, String>,
    key: &[u8; 32],
    salt: &[u8],
) -> Result<(), AppError> {
    let mut nonce_bytes = [0u8; 12];
    rand::rng().fill_bytes(&mut nonce_bytes);

    let cipher = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| AppError::auth("Invalid cipher key length.", None))?;
    let plaintext = serde_json::to_vec(map)
        .map_err(|e| AppError::server(format!("Failed to serialize credential map: {e}"), None))?;
    let nonce = Nonce::from(nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: &plaintext,
                aad: spec.aad,
            },
        )
        .map_err(|_| AppError::server("Failed to encrypt credential store.", None))?;

    let b64 = base64::engine::general_purpose::STANDARD;
    let env = EncryptedVaultEnvelope {
        version: 1,
        kdf: spec.expected_kdf.to_string(),
        salt_b64: b64.encode(salt),
        nonce_b64: b64.encode(nonce_bytes),
        ciphertext_b64: b64.encode(ciphertext),
    };
    let encoded = serde_json::to_vec_pretty(&env)
        .map_err(|e| AppError::server(format!("Failed to serialize vault envelope: {e}"), None))?;
    atomic_write_bytes(spec.path, &encoded, true)
}

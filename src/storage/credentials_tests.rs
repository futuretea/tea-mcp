use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use tempfile::TempDir;

struct InMemoryMasterKeyProvider {
    stored: RwLock<Option<String>>,
    load_calls: AtomicUsize,
    save_calls: AtomicUsize,
}

impl InMemoryMasterKeyProvider {
    fn new() -> Self {
        Self {
            stored: RwLock::new(None),
            load_calls: AtomicUsize::new(0),
            save_calls: AtomicUsize::new(0),
        }
    }

    fn set_raw(&self, val: Option<String>) {
        *self.stored.write().unwrap() = val;
    }
}

impl MasterKeyProvider for InMemoryMasterKeyProvider {
    fn load_key(&self) -> Result<Option<RedactedSecret>, AppError> {
        self.load_calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.stored.read().unwrap().clone().map(RedactedSecret::new))
    }

    fn save_key(&self, encoded: &RedactedSecret) -> Result<(), AppError> {
        self.save_calls.fetch_add(1, Ordering::SeqCst);
        *self.stored.write().unwrap() = Some(encoded.expose().to_string());
        Ok(())
    }
}

#[test]
fn headless_missing_keychain_refuses_silent_fallback_without_creating_files() {
    let dir = TempDir::new().unwrap();
    let paths = AppPaths::resolve(Some(dir.path().to_path_buf()));
    let backend = KeychainBackend::with_simulated_unavailable(paths, "NoStorageAccess: no dbus");

    let get_err = backend.get_secret("auth:default").unwrap_err();
    assert_eq!(get_err.exit.as_u8(), 4);
    assert!(
        get_err
            .hint
            .as_deref()
            .unwrap_or("")
            .contains("TEA_MCP_CREDENTIAL_STORE=encrypted-file")
    );
    let set_err = backend
        .set_secret("auth:default", &RedactedSecret::new("tok_secret_123"))
        .unwrap_err();
    assert_eq!(set_err.exit.as_u8(), 4);
    let del_err = backend.delete_secret("auth:default").unwrap_err();
    assert_eq!(del_err.exit.as_u8(), 4);
    assert_eq!(
        std::fs::read_dir(dir.path()).unwrap().count(),
        0,
        "no files may be created in TEA_MCP_HOME when keychain is unavailable"
    );
}

#[test]
fn keychain_backend_single_master_key_caches_reads_and_never_rewrites_keychain() {
    let dir = TempDir::new().unwrap();
    let paths = AppPaths::resolve(Some(dir.path().to_path_buf()));
    let provider = Arc::new(InMemoryMasterKeyProvider::new());
    let backend = KeychainBackend::with_provider(paths.clone(), provider.clone());

    assert!(
        backend
            .get_secret(&auth_slot("https://a.example#default"))
            .unwrap()
            .is_none()
    );
    assert_eq!(provider.load_calls.load(Ordering::SeqCst), 1);
    assert_eq!(provider.save_calls.load(Ordering::SeqCst), 0);
    assert!(!paths.keychain_vault_file().exists());

    backend
        .set_secret(
            &auth_slot("https://a.example#default"),
            &RedactedSecret::new("tok-a-1"),
        )
        .unwrap();
    backend
        .set_secret(
            &auth_slot("https://b.example#work"),
            &RedactedSecret::new("tok-b-1"),
        )
        .unwrap();
    backend
        .set_secret(
            &session_slot("demo"),
            &RedactedSecret::new("hdr-secret-999"),
        )
        .unwrap();
    backend
        .set_secret(
            &auth_slot("https://a.example#default"),
            &RedactedSecret::new("tok-a-2"),
        )
        .unwrap();

    assert_eq!(provider.save_calls.load(Ordering::SeqCst), 1);
    assert_eq!(provider.load_calls.load(Ordering::SeqCst), 3);

    let vault_path = paths.keychain_vault_file();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&vault_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "keychain-vault.enc must enforce 0600 permissions"
        );
    }
    let raw_disk = std::fs::read_to_string(&vault_path).unwrap();
    assert!(!raw_disk.contains("tok-a-2"));
    assert!(!raw_disk.contains("hdr-secret-999"));
    assert_eq!(
        backend
            .get_secret(&auth_slot("https://a.example#default"))
            .unwrap()
            .unwrap()
            .expose(),
        "tok-a-2"
    );
    assert_eq!(provider.load_calls.load(Ordering::SeqCst), 3);
}

#[test]
fn keychain_backend_fresh_instance_reads_once_and_deleting_last_slot_cleans_vault() {
    let dir = TempDir::new().unwrap();
    let paths = AppPaths::resolve(Some(dir.path().to_path_buf()));
    let provider = Arc::new(InMemoryMasterKeyProvider::new());
    let writer = KeychainBackend::with_provider(paths.clone(), provider.clone());
    writer
        .set_secret(
            &auth_slot("https://b.example#work"),
            &RedactedSecret::new("tok-b-1"),
        )
        .unwrap();
    writer
        .set_secret(
            &session_slot("demo"),
            &RedactedSecret::new("hdr-secret-999"),
        )
        .unwrap();
    let loads_before = provider.load_calls.load(Ordering::SeqCst);

    let reader = KeychainBackend::with_provider(paths.clone(), provider.clone());
    assert_eq!(
        reader
            .get_secret(&auth_slot("https://b.example#work"))
            .unwrap()
            .unwrap()
            .expose(),
        "tok-b-1"
    );
    assert_eq!(
        reader
            .get_secret(&session_slot("demo"))
            .unwrap()
            .unwrap()
            .expose(),
        "hdr-secret-999"
    );
    assert_eq!(provider.load_calls.load(Ordering::SeqCst), loads_before + 1);
    assert_eq!(provider.save_calls.load(Ordering::SeqCst), 1);

    let vault_path = paths.keychain_vault_file();
    reader
        .delete_secret(&auth_slot("https://b.example#work"))
        .unwrap();
    assert!(vault_path.exists());
    reader.delete_secret(&session_slot("demo")).unwrap();
    assert!(!vault_path.exists());
    assert!(provider.stored.read().unwrap().is_some());
}

#[test]
fn keychain_backend_orphan_vault_without_master_key_fails_closed() {
    let dir = TempDir::new().unwrap();
    let paths = AppPaths::resolve(Some(dir.path().to_path_buf()));
    let provider = Arc::new(InMemoryMasterKeyProvider::new());
    let writer = KeychainBackend::with_provider(paths.clone(), provider.clone());
    writer
        .set_secret(
            &auth_slot("https://a.example#default"),
            &RedactedSecret::new("secret-1"),
        )
        .unwrap();

    provider.set_raw(None);
    let orphan_reader = KeychainBackend::with_provider(paths, provider.clone());
    assert_eq!(
        orphan_reader
            .get_secret(&auth_slot("https://a.example#default"))
            .unwrap_err()
            .exit
            .as_u8(),
        4
    );
    assert_eq!(
        orphan_reader
            .set_secret(
                &auth_slot("https://b.example#default"),
                &RedactedSecret::new("new"),
            )
            .unwrap_err()
            .exit
            .as_u8(),
        4
    );
    assert_eq!(
        orphan_reader
            .delete_secret(&auth_slot("https://a.example#default"))
            .unwrap_err()
            .exit
            .as_u8(),
        4
    );
    assert!(provider.stored.read().unwrap().is_none());
}

#[test]
fn keychain_backend_rejects_corrupted_master_key_bad_kdf_and_tampered_vault() {
    let dir = TempDir::new().unwrap();
    let paths = AppPaths::resolve(Some(dir.path().to_path_buf()));
    let provider = Arc::new(InMemoryMasterKeyProvider::new());
    let writer = KeychainBackend::with_provider(paths.clone(), provider.clone());
    writer
        .set_secret(
            &auth_slot("https://a.example#default"),
            &RedactedSecret::new("secret-1"),
        )
        .unwrap();
    let orig_key = provider.stored.read().unwrap().clone().unwrap();

    for bad_key in [
        "not-valid-base64!!!".to_string(),
        base64::engine::general_purpose::STANDARD.encode(b"short-key"),
    ] {
        provider.set_raw(Some(bad_key));
        let checker = KeychainBackend::with_provider(paths.clone(), provider.clone());
        let err = checker
            .get_secret(&auth_slot("https://a.example#default"))
            .unwrap_err();
        assert_eq!(err.exit.as_u8(), 4);
        assert!(
            err.hint
                .as_deref()
                .unwrap_or("")
                .contains("Delete or replace the corrupted")
        );
    }

    provider.set_raw(Some(orig_key));
    let vault_path = paths.keychain_vault_file();
    let orig_val: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&vault_path).unwrap()).unwrap();

    let mut bad_kdf = orig_val.clone();
    bad_kdf["kdf"] = serde_json::json!("argon2id");
    std::fs::write(&vault_path, serde_json::to_vec(&bad_kdf).unwrap()).unwrap();
    let checker = KeychainBackend::with_provider(paths, provider);
    assert_eq!(
        checker
            .get_secret(&auth_slot("https://a.example#default"))
            .unwrap_err()
            .exit
            .as_u8(),
        4
    );

    let mut tampered = orig_val;
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut ct = b64
        .decode(tampered["ciphertext_b64"].as_str().unwrap())
        .unwrap();
    ct[0] ^= 0xFF;
    tampered["ciphertext_b64"] = serde_json::json!(b64.encode(ct));
    std::fs::write(&vault_path, serde_json::to_vec(&tampered).unwrap()).unwrap();
    assert_eq!(
        checker
            .get_secret(&auth_slot("https://a.example#default"))
            .unwrap_err()
            .exit
            .as_u8(),
        4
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
    let backend = EncryptedFileBackend::new(paths.clone(), EncryptedKeySource::KeyFile(valid_key));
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
    let empty_backend = EncryptedFileBackend::new(paths, EncryptedKeySource::KeyFile(empty_key));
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

    let mut bad_ver = orig_val.clone();
    bad_ver["version"] = serde_json::json!(2);
    std::fs::write(&vault_path, serde_json::to_vec(&bad_ver).unwrap()).unwrap();
    assert_eq!(backend.get_secret("auth:hdr").unwrap_err().exit.as_u8(), 4);

    let mut bad_kdf = orig_val.clone();
    bad_kdf["kdf"] = serde_json::json!("plaintext");
    std::fs::write(&vault_path, serde_json::to_vec(&bad_kdf).unwrap()).unwrap();
    assert_eq!(backend.get_secret("auth:hdr").unwrap_err().exit.as_u8(), 4);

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

#[test]
fn remove_keychain_vault_removes_under_lock_skips_missing_and_surfaces_errors() {
    let dir = TempDir::new().unwrap();
    let paths = AppPaths::resolve(Some(dir.path().to_path_buf()));

    // Missing vault returns Ok(()) without creating a lock file.
    remove_keychain_vault(&paths).unwrap();
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);

    // Existing vault is removed cleanly under lock.
    let vault_path = paths.keychain_vault_file();
    std::fs::write(&vault_path, b"orphaned-vault").unwrap();
    remove_keychain_vault(&paths).unwrap();
    assert!(!vault_path.exists());
    assert!(paths.keychain_vault_lock_file().exists());

    // Non-NotFound failure (e.g., directory at vault path) surfaces an error instead of swallowing it.
    std::fs::create_dir(&vault_path).unwrap();
    let err = remove_keychain_vault(&paths).unwrap_err();
    assert_eq!(err.exit.as_u8(), 2);
}

struct ColdStartRaceProvider {
    inner: Arc<InMemoryMasterKeyProvider>,
    peer_paths: AppPaths,
    peer_slot: String,
    peer_val: String,
    triggered: std::sync::atomic::AtomicBool,
}

impl MasterKeyProvider for ColdStartRaceProvider {
    fn load_key(&self) -> Result<Option<RedactedSecret>, AppError> {
        if !self.triggered.swap(true, Ordering::SeqCst) {
            // Simulate a concurrent peer completing cold-start key+vault creation right after our None probe.
            let peer = KeychainBackend::with_provider(self.peer_paths.clone(), self.inner.clone());
            peer.set_secret(&self.peer_slot, &RedactedSecret::new(&self.peer_val))
                .unwrap();
            return Ok(None);
        }
        self.inner.load_key()
    }

    fn save_key(&self, encoded: &RedactedSecret) -> Result<(), AppError> {
        self.inner.save_key(encoded)
    }
}

#[test]
fn keychain_backend_cold_start_toctou_reprobe_recovers_on_get_set_and_delete() {
    for op in ["get", "set", "delete"] {
        let dir = TempDir::new().unwrap();
        let paths = AppPaths::resolve(Some(dir.path().to_path_buf()));
        let inner = Arc::new(InMemoryMasterKeyProvider::new());
        let racing = Arc::new(ColdStartRaceProvider {
            inner: inner.clone(),
            peer_paths: paths.clone(),
            peer_slot: session_slot("peer"),
            peer_val: "peer-secret".into(),
            triggered: std::sync::atomic::AtomicBool::new(false),
        });
        let backend = KeychainBackend::with_provider(paths.clone(), racing);
        match op {
            "get" => {
                let got = backend.get_secret(&session_slot("peer")).unwrap().unwrap();
                assert_eq!(got.expose(), "peer-secret");
            }
            "set" => {
                backend
                    .set_secret(&session_slot("mine"), &RedactedSecret::new("my-secret"))
                    .unwrap();
                assert_eq!(
                    backend
                        .get_secret(&session_slot("peer"))
                        .unwrap()
                        .unwrap()
                        .expose(),
                    "peer-secret"
                );
                assert_eq!(
                    backend
                        .get_secret(&session_slot("mine"))
                        .unwrap()
                        .unwrap()
                        .expose(),
                    "my-secret"
                );
            }
            "delete" => {
                backend.delete_secret(&session_slot("peer")).unwrap();
                assert!(!paths.keychain_vault_file().exists());
            }
            _ => unreachable!(),
        }
        assert_eq!(inner.save_calls.load(Ordering::SeqCst), 1);
    }
}

#[cfg(unix)]
#[test]
fn vault_rejects_regular_and_dangling_symlinks_for_both_backends() {
    let dir = TempDir::new().unwrap();
    let paths = AppPaths::resolve(Some(dir.path().to_path_buf()));
    let outside = dir.path().join("outside.txt");
    std::fs::write(&outside, b"external-data").unwrap();
    let missing_target = dir.path().join("does-not-exist.txt");

    let provider = Arc::new(InMemoryMasterKeyProvider::new());
    let valid_key = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);

    for (has_key, target) in [
        (false, outside.as_path()),
        (true, outside.as_path()),
        (false, missing_target.as_path()),
        (true, missing_target.as_path()),
    ] {
        let kc_vault = paths.keychain_vault_file();
        let _ = std::fs::remove_file(&kc_vault);
        std::os::unix::fs::symlink(target, &kc_vault).unwrap();
        provider.set_raw(has_key.then(|| valid_key.clone()));
        let kc = KeychainBackend::with_provider(paths.clone(), provider.clone());
        assert_eq!(kc.get_secret("auth:a").unwrap_err().exit.as_u8(), 4);
        assert_eq!(
            kc.set_secret("auth:a", &RedactedSecret::new("v"))
                .unwrap_err()
                .exit
                .as_u8(),
            4
        );
        assert_eq!(kc.delete_secret("auth:a").unwrap_err().exit.as_u8(), 4);

        let enc_vault = paths.encrypted_credentials_file();
        let _ = std::fs::remove_file(&enc_vault);
        std::os::unix::fs::symlink(target, &enc_vault).unwrap();
        let enc = EncryptedFileBackend::new(
            paths.clone(),
            EncryptedKeySource::Passphrase(RedactedSecret::new("sym-pass")),
        );
        assert_eq!(enc.get_secret("auth:a").unwrap_err().exit.as_u8(), 4);
        assert_eq!(
            enc.set_secret("auth:a", &RedactedSecret::new("v"))
                .unwrap_err()
                .exit
                .as_u8(),
            4
        );
    }
}

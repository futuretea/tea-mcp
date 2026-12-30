use super::*;
use crate::cli::args::EncryptedKeySource;
use crate::error::AppError;
use crate::storage::credentials::EncryptedFileBackend;
use crate::storage::sessions::AuthProfileMeta;
use rmcp::transport::auth::OAuthTokenResponse;
use std::sync::atomic::{AtomicUsize, Ordering};
use tempfile::TempDir;

struct CountingBackend {
    inner: Arc<dyn CredentialBackend>,
    get_calls: AtomicUsize,
    set_calls: AtomicUsize,
    del_calls: AtomicUsize,
}

impl CountingBackend {
    fn new(inner: Arc<dyn CredentialBackend>) -> Self {
        Self {
            inner,
            get_calls: AtomicUsize::new(0),
            set_calls: AtomicUsize::new(0),
            del_calls: AtomicUsize::new(0),
        }
    }
}

impl CredentialBackend for CountingBackend {
    fn backend_name(&self) -> &'static str {
        self.inner.backend_name()
    }

    fn get_secret(&self, slot: &str) -> Result<Option<RedactedSecret>, AppError> {
        self.get_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.get_secret(slot)
    }

    fn set_secret(&self, slot: &str, value: &RedactedSecret) -> Result<(), AppError> {
        self.set_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.set_secret(slot, value)
    }

    fn delete_secret(&self, slot: &str) -> Result<(), AppError> {
        self.del_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.delete_secret(slot)
    }
}

fn make_creds_with_expiry(
    access: &str,
    refresh: &str,
    expires_in: u64,
    received_at: Option<u64>,
) -> StoredCredentials {
    let token: OAuthTokenResponse = serde_json::from_value(serde_json::json!({
        "access_token": access,
        "token_type": "Bearer",
        "refresh_token": refresh,
        "expires_in": expires_in
    }))
    .unwrap();
    StoredCredentials::new("client-1".into(), Some(token), vec![], received_at)
}

fn make_creds(access: &str, refresh: &str) -> StoredCredentials {
    make_creds_with_expiry(access, refresh, 3600, None)
}

fn access_token_of(creds: &StoredCredentials) -> String {
    let val = serde_json::to_value(creds.token_response.as_ref().unwrap()).unwrap();
    val["access_token"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn oauth_concurrent_refresh_lock_and_stale_invalid_grant_guard() {
    let dir = TempDir::new().unwrap();
    let paths = AppPaths::resolve(Some(dir.path().to_path_buf()));
    let backend: Arc<dyn CredentialBackend> = Arc::new(EncryptedFileBackend::new(
        paths.clone(),
        EncryptedKeySource::Passphrase(RedactedSecret::new("test-pass")),
    ));
    let store = Arc::new(ProfileCredentialStore::new(
        "https://mcp.example.com#default",
        paths.clone(),
        Arc::clone(&backend),
    ));
    let other_store = ProfileCredentialStore::new("https://mcp.example.com#other", paths, backend);

    let guard = store.acquire_refresh_guard().await.unwrap();
    assert!(guard.is_some());

    // Distinct profile_key must NOT be blocked by the first profile's lock.
    let other_guard = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        other_store.acquire_refresh_guard(),
    )
    .await
    .expect("distinct profile lock must not block")
    .unwrap();
    drop(other_guard);

    // Concurrent contender on the SAME profile_key MUST block until guard is released.
    let contender_store = Arc::clone(&store);
    let mut contender = tokio::spawn(async move {
        let g = contender_store.acquire_refresh_guard().await.unwrap();
        assert!(g.is_some());
    });
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(150), &mut contender)
            .await
            .is_err(),
        "second acquirer on same profile_key must block while first guard is held"
    );

    let old_creds = make_creds("tok-old", "ref-old");
    let new_creds = make_creds("tok-new", "ref-new");
    store.save(old_creds.clone()).await.unwrap();
    store.save(new_creds.clone()).await.unwrap();

    // Stale rejection for old_creds MUST NOT erase new_creds (I3).
    store.on_refresh_token_rejected(&old_creds).await.unwrap();
    let after_stale = store.load().await.unwrap().expect("new creds preserved");
    assert_eq!(access_token_of(&after_stale), "tok-new");

    // Matching rejection for current new_creds MUST clear stored credentials.
    store.on_refresh_token_rejected(&new_creds).await.unwrap();
    assert!(store.load().await.unwrap().is_none());

    drop(guard);
    tokio::time::timeout(std::time::Duration::from_secs(2), contender)
        .await
        .expect("second acquirer must complete after first guard drops")
        .unwrap();
}

#[tokio::test]
async fn profile_store_caches_fresh_token_across_repeated_loads() {
    let dir = TempDir::new().unwrap();
    let paths = AppPaths::resolve(Some(dir.path().to_path_buf()));
    let inner: Arc<dyn CredentialBackend> = Arc::new(EncryptedFileBackend::new(
        paths.clone(),
        EncryptedKeySource::Passphrase(RedactedSecret::new("cache-pass")),
    ));
    let now = ProfileCredentialStore::now_epoch_secs();
    let writer = ProfileCredentialStore::new(
        "https://mcp.example.com#default",
        paths.clone(),
        Arc::clone(&inner),
    );
    writer
        .save(make_creds_with_expiry(
            "tok-fresh",
            "ref-1",
            3600,
            Some(now),
        ))
        .await
        .unwrap();

    let counting = Arc::new(CountingBackend::new(inner));
    let reader =
        ProfileCredentialStore::new("https://mcp.example.com#default", paths, counting.clone());
    for _ in 0..10 {
        let loaded = reader.load().await.unwrap().expect("token loaded");
        assert_eq!(access_token_of(&loaded), "tok-fresh");
    }
    assert_eq!(
        counting.get_calls.load(Ordering::SeqCst),
        1,
        "fresh token must be served from memory after initial load"
    );
}

#[tokio::test]
async fn profile_store_bypasses_cache_near_expiry_and_picks_up_peer_refresh() {
    let dir = TempDir::new().unwrap();
    let paths = AppPaths::resolve(Some(dir.path().to_path_buf()));
    let inner: Arc<dyn CredentialBackend> = Arc::new(EncryptedFileBackend::new(
        paths.clone(),
        EncryptedKeySource::Passphrase(RedactedSecret::new("expiry-pass")),
    ));
    let now = ProfileCredentialStore::now_epoch_secs();
    let expiring = make_creds_with_expiry(
        "tok-expiring",
        "ref-old",
        3600,
        Some(now.saturating_sub(3580)),
    );
    let peer_store = ProfileCredentialStore::new(
        "https://mcp.example.com#default",
        paths.clone(),
        Arc::clone(&inner),
    );
    peer_store.save(expiring).await.unwrap();

    let counting = Arc::new(CountingBackend::new(Arc::clone(&inner)));
    let reader =
        ProfileCredentialStore::new("https://mcp.example.com#default", paths, counting.clone());
    let first = reader.load().await.unwrap().unwrap();
    assert_eq!(access_token_of(&first), "tok-expiring");
    assert_eq!(counting.get_calls.load(Ordering::SeqCst), 1);

    let refreshed = make_creds_with_expiry("tok-peer-new", "ref-new", 3600, Some(now));
    peer_store.save(refreshed).await.unwrap();

    let second = reader.load().await.unwrap().unwrap();
    assert_eq!(access_token_of(&second), "tok-peer-new");
    assert_eq!(counting.get_calls.load(Ordering::SeqCst), 2);

    let third = reader.load().await.unwrap().unwrap();
    assert_eq!(access_token_of(&third), "tok-peer-new");
    assert_eq!(counting.get_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn profile_store_invalidates_cache_on_refresh_guard_and_cas_rejection() {
    let dir = TempDir::new().unwrap();
    let paths = AppPaths::resolve(Some(dir.path().to_path_buf()));
    let inner: Arc<dyn CredentialBackend> = Arc::new(EncryptedFileBackend::new(
        paths.clone(),
        EncryptedKeySource::Passphrase(RedactedSecret::new("guard-pass")),
    ));
    let now = ProfileCredentialStore::now_epoch_secs();
    let peer = ProfileCredentialStore::new(
        "https://mcp.example.com#default",
        paths.clone(),
        Arc::clone(&inner),
    );
    let v1 = make_creds_with_expiry("tok-v1", "ref-v1", 3600, Some(now));
    peer.save(v1.clone()).await.unwrap();

    let counting = Arc::new(CountingBackend::new(Arc::clone(&inner)));
    let reader =
        ProfileCredentialStore::new("https://mcp.example.com#default", paths, counting.clone());
    assert_eq!(
        access_token_of(&reader.load().await.unwrap().unwrap()),
        "tok-v1"
    );
    assert_eq!(counting.get_calls.load(Ordering::SeqCst), 1);

    let v2 = make_creds_with_expiry("tok-v2", "ref-v2", 3600, Some(now));
    peer.save(v2.clone()).await.unwrap();

    let guard = reader.acquire_refresh_guard().await.unwrap();
    assert_eq!(
        access_token_of(&reader.load().await.unwrap().unwrap()),
        "tok-v2"
    );
    assert_eq!(counting.get_calls.load(Ordering::SeqCst), 2);
    drop(guard);

    let v3 = make_creds_with_expiry("tok-v3", "ref-v3", 3600, Some(now));
    peer.save(v3.clone()).await.unwrap();
    reader.on_refresh_token_rejected(&v2).await.unwrap();
    assert_eq!(counting.get_calls.load(Ordering::SeqCst), 3);
    assert_eq!(
        access_token_of(&reader.load().await.unwrap().unwrap()),
        "tok-v3"
    );
    assert_eq!(counting.get_calls.load(Ordering::SeqCst), 3);

    reader.on_refresh_token_rejected(&v3).await.unwrap();
    assert!(reader.load().await.unwrap().is_none());
}

struct FailingDeleteBackend {
    inner: Arc<dyn CredentialBackend>,
    get_calls: AtomicUsize,
}

impl CredentialBackend for FailingDeleteBackend {
    fn backend_name(&self) -> &'static str {
        self.inner.backend_name()
    }

    fn get_secret(&self, slot: &str) -> Result<Option<RedactedSecret>, AppError> {
        self.get_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.get_secret(slot)
    }

    fn set_secret(&self, slot: &str, value: &RedactedSecret) -> Result<(), AppError> {
        self.inner.set_secret(slot, value)
    }

    fn delete_secret(&self, _slot: &str) -> Result<(), AppError> {
        Err(AppError::server("transient delete failure", None))
    }
}

#[tokio::test]
async fn on_refresh_token_rejected_clears_cache_even_when_backend_delete_fails() {
    let dir = TempDir::new().unwrap();
    let paths = AppPaths::resolve(Some(dir.path().to_path_buf()));
    let inner: Arc<dyn CredentialBackend> = Arc::new(EncryptedFileBackend::new(
        paths.clone(),
        EncryptedKeySource::Passphrase(RedactedSecret::new("fail-del-pass")),
    ));
    let now = ProfileCredentialStore::now_epoch_secs();
    let failing = Arc::new(FailingDeleteBackend {
        inner: Arc::clone(&inner),
        get_calls: AtomicUsize::new(0),
    });
    let store =
        ProfileCredentialStore::new("https://mcp.example.com#default", paths, failing.clone());
    let rejected = make_creds_with_expiry("tok-rejected", "ref-rejected", 3600, Some(now));
    store.save(rejected.clone()).await.unwrap();

    assert!(store.on_refresh_token_rejected(&rejected).await.is_err());
    assert_eq!(failing.get_calls.load(Ordering::SeqCst), 1);

    let _ = store.load().await.unwrap();
    assert_eq!(failing.get_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn save_and_clear_sync_oauth_profile_expiry_without_mutating_updated_at() {
    let dir = TempDir::new().unwrap();
    let paths = AppPaths::resolve(Some(dir.path().to_path_buf()));
    let backend: Arc<dyn CredentialBackend> = Arc::new(EncryptedFileBackend::new(
        paths.clone(),
        EncryptedKeySource::Passphrase(RedactedSecret::new("sync-meta-pass")),
    ));
    let key = "https://mcp.example.com/mcp#default";
    let store = ProfileCredentialStore::new(key, paths.clone(), Arc::clone(&backend));

    // Saving before profiles.json exists must not fabricate an empty profiles.json.
    let now = ProfileCredentialStore::now_epoch_secs();
    store
        .save(make_creds_with_expiry("tok-init", "ref-1", 60, Some(now)))
        .await
        .unwrap();
    assert!(!paths.profiles_file().exists());

    // Seed an existing AuthProfileMeta with an older expires_at and fixed updated_at.
    let sessions = SessionStore::new(paths.clone());
    let initial_updated_at = Utc::now() - ChronoDuration::hours(2);
    let old_expires_at = DateTime::<Utc>::from_timestamp((now + 60) as i64, 0).unwrap();
    sessions
        .update_profiles(|reg| {
            reg.profiles.insert(
                key.to_string(),
                AuthProfileMeta {
                    key: key.to_string(),
                    profile: "default".into(),
                    server_url: "https://mcp.example.com/mcp".into(),
                    issuer: Some("https://old-issuer.example.com".into()),
                    grant: "authorization-code".into(),
                    provider: None,
                    account: None,
                    scopes: vec!["read".into()],
                    expires_at: Some(old_expires_at),
                    store_backend: "encrypted-file".into(),
                    updated_at: initial_updated_at,
                },
            );
            Ok(())
        })
        .unwrap();

    // Refreshing saves a new token expiring in 7200s -> profiles.json updates expires_at & scopes,
    // while keeping updated_at intact so live bridges keep their config_fingerprint.
    let refreshed_at = now + 30;
    let mut refreshed = make_creds_with_expiry("tok-refreshed", "ref-2", 7200, Some(refreshed_at));
    refreshed.granted_scopes = vec!["read".into(), "write".into()];
    refreshed.issuer = Some("https://issuer.example.com".into());
    store.save(refreshed).await.unwrap();

    let after_refresh = sessions.load_profiles().unwrap().profiles[key].clone();
    let expected_exp = DateTime::<Utc>::from_timestamp((refreshed_at + 7200) as i64, 0).unwrap();
    assert_eq!(after_refresh.expires_at, Some(expected_exp));
    assert_eq!(after_refresh.scopes, vec!["read", "write"]);
    assert_eq!(
        after_refresh.issuer.as_deref(),
        Some("https://issuer.example.com")
    );
    assert_eq!(after_refresh.updated_at, initial_updated_at);

    // Clearing revoked credentials clears stale future expires_at in profiles.json.
    store.clear().await.unwrap();
    let after_clear = sessions.load_profiles().unwrap().profiles[key].clone();
    assert_eq!(after_clear.expires_at, None);
    assert_eq!(after_clear.updated_at, initial_updated_at);
}

#[tokio::test]
async fn save_preserves_scopes_handles_huge_expiry_and_skips_non_oauth_grants() {
    let dir = TempDir::new().unwrap();
    let paths = AppPaths::resolve(Some(dir.path().to_path_buf()));
    let backend: Arc<dyn CredentialBackend> = Arc::new(EncryptedFileBackend::new(
        paths.clone(),
        EncryptedKeySource::Passphrase(RedactedSecret::new("sync-meta-edge-pass")),
    ));
    let key = "https://mcp.example.com/edge#default";
    let store = ProfileCredentialStore::new(key, paths.clone(), Arc::clone(&backend));
    let sessions = SessionStore::new(paths.clone());
    let now = ProfileCredentialStore::now_epoch_secs();
    let initial_updated_at = Utc::now() - ChronoDuration::hours(1);

    sessions
        .update_profiles(|reg| {
            reg.profiles.insert(
                key.to_string(),
                AuthProfileMeta {
                    key: key.to_string(),
                    profile: "default".into(),
                    server_url: "https://mcp.example.com/edge".into(),
                    issuer: None,
                    grant: "authorization-code".into(),
                    provider: None,
                    account: None,
                    scopes: vec!["read".into(), "write".into()],
                    expires_at: None,
                    store_backend: "encrypted-file".into(),
                    updated_at: initial_updated_at,
                },
            );
            Ok(())
        })
        .unwrap();

    // Empty granted_scopes preserves existing scopes; out-of-range expires_in yields None safely.
    let mut huge_exp = make_creds_with_expiry("tok-huge", "ref-3", u64::MAX / 2, Some(now));
    huge_exp.granted_scopes = vec![];
    store.save(huge_exp).await.unwrap();
    let after_huge = sessions.load_profiles().unwrap().profiles[key].clone();
    assert_eq!(after_huge.expires_at, None);
    assert_eq!(after_huge.scopes, vec!["read", "write"]);

    // Switching profile to bearer/exec protects it from stale OAuth bridge save/clear writes.
    let bearer_exp = Utc::now() + ChronoDuration::hours(24);
    sessions
        .update_profiles(|reg| {
            let meta = reg.profiles.get_mut(key).unwrap();
            meta.grant = "bearer".into();
            meta.expires_at = Some(bearer_exp);
            Ok(())
        })
        .unwrap();
    store
        .save(make_creds_with_expiry("tok-late", "ref-4", 300, Some(now)))
        .await
        .unwrap();
    store.clear().await.unwrap();
    let after_bearer = sessions.load_profiles().unwrap().profiles[key].clone();
    assert_eq!(after_bearer.grant, "bearer");
    assert_eq!(after_bearer.expires_at, Some(bearer_exp));
}

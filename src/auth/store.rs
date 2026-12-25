use crate::error::RedactedSecret;
use crate::mcp::register_secret_in_sink;
use crate::paths::AppPaths;
use crate::storage::acquire_exclusive_lock;
use crate::storage::credentials::{CredentialBackend, auth_slot};
use async_trait::async_trait;
use rmcp::transport::auth::{
    AuthError, CredentialRefreshGuard, CredentialStore, StoredCredentials,
};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Mirrors `rmcp::transport::auth::AuthorizationManager::REFRESH_BUFFER_SECS`.
const RMCP_REFRESH_BUFFER_SECS: u64 = 30;

#[derive(Clone)]
struct CachedCredentials {
    creds: StoredCredentials,
    expires_in_secs: Option<u64>,
}

impl CachedCredentials {
    fn from_creds(creds: StoredCredentials) -> Self {
        let expires_in_secs = creds
            .token_response
            .as_ref()
            .and_then(|resp| serde_json::to_value(resp).ok())
            .and_then(|val| val.get("expires_in").and_then(|v| v.as_u64()));
        Self {
            creds,
            expires_in_secs,
        }
    }

    fn is_fresh_at(&self, now_epoch_secs: u64) -> bool {
        if self.creds.token_response.is_none() {
            return false;
        }
        let (Some(expires_secs), Some(received_at)) =
            (self.expires_in_secs, self.creds.token_received_at)
        else {
            return true;
        };
        let elapsed = now_epoch_secs.saturating_sub(received_at);
        let remaining = expires_secs.saturating_sub(elapsed);
        let buffer = RMCP_REFRESH_BUFFER_SECS.min(expires_secs / 2).max(1);
        remaining > buffer
    }
}

/// Bridges `rmcp`'s `CredentialStore` trait onto `tea-mcp`'s `CredentialBackend`
/// with per-profile isolated OS refresh locks, expiry-aware in-memory caching,
/// and CAS `invalid_grant` protection (I3).
pub struct ProfileCredentialStore {
    pub profile_key: String,
    pub paths: AppPaths,
    pub backend: Arc<dyn CredentialBackend>,
    secret_sink: Option<Arc<RwLock<Vec<String>>>>,
    cache: RwLock<Option<CachedCredentials>>,
}

impl ProfileCredentialStore {
    pub fn new(
        profile_key: impl Into<String>,
        paths: AppPaths,
        backend: Arc<dyn CredentialBackend>,
    ) -> Self {
        Self {
            profile_key: profile_key.into(),
            paths,
            backend,
            secret_sink: None,
            cache: RwLock::new(None),
        }
    }

    pub fn with_secret_sink(mut self, sink: Arc<RwLock<Vec<String>>>) -> Self {
        self.secret_sink = Some(sink);
        self
    }

    fn now_epoch_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    fn read_fresh_cached(&self, now_epoch_secs: u64) -> Option<StoredCredentials> {
        let guard = self.cache.read().unwrap_or_else(|e| e.into_inner());
        let entry = guard.as_ref()?;
        entry
            .is_fresh_at(now_epoch_secs)
            .then(|| entry.creds.clone())
    }

    fn update_cache(&self, creds: &StoredCredentials) {
        let next = creds
            .token_response
            .is_some()
            .then(|| CachedCredentials::from_creds(creds.clone()));
        *self.cache.write().unwrap_or_else(|e| e.into_inner()) = next;
    }

    fn clear_cache(&self) {
        *self.cache.write().unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn record_tokens(&self, creds: &StoredCredentials) {
        let Some(sink) = &self.secret_sink else {
            return;
        };
        let Some(resp) = creds.token_response.as_ref() else {
            return;
        };
        let Ok(val) = serde_json::to_value(resp) else {
            return;
        };
        for field in ["access_token", "refresh_token"] {
            if let Some(tok) = val.get(field).and_then(|v| v.as_str()) {
                register_secret_in_sink(sink, tok);
            }
        }
    }

    fn slot(&self) -> String {
        auth_slot(&self.profile_key)
    }

    fn extract_refresh_token(creds: &StoredCredentials) -> Option<String> {
        let resp = creds.token_response.as_ref()?;
        let val = serde_json::to_value(resp).ok()?;
        val.get("refresh_token")
            .and_then(|v| v.as_str())
            .map(ToString::to_string)
    }

    async fn load_from_backend(
        &self,
        populate_cache: bool,
    ) -> Result<Option<StoredCredentials>, AuthError> {
        let backend = Arc::clone(&self.backend);
        let slot = self.slot();
        let raw = tokio::task::spawn_blocking(move || backend.get_secret(&slot))
            .await
            .map_err(|e| AuthError::CredentialStoreError(format!("join error: {e}")))?
            .map_err(|e| AuthError::CredentialStoreError(e.message))?;

        let Some(secret) = raw else {
            self.clear_cache();
            return Ok(None);
        };
        let creds: StoredCredentials = serde_json::from_str(secret.expose())
            .map_err(|e| AuthError::CredentialStoreError(format!("corrupted credentials: {e}")))?;
        self.record_tokens(&creds);
        if populate_cache {
            self.update_cache(&creds);
        }
        Ok(Some(creds))
    }
}

#[async_trait]
impl CredentialStore for ProfileCredentialStore {
    async fn load(&self) -> Result<Option<StoredCredentials>, AuthError> {
        if let Some(cached) = self.read_fresh_cached(Self::now_epoch_secs()) {
            return Ok(Some(cached));
        }
        self.load_from_backend(true).await
    }

    async fn save(&self, credentials: StoredCredentials) -> Result<(), AuthError> {
        self.record_tokens(&credentials);
        let serialized = serde_json::to_string(&credentials)
            .map_err(|e| AuthError::CredentialStoreError(format!("serialize error: {e}")))?;
        let backend = Arc::clone(&self.backend);
        let slot = self.slot();
        tokio::task::spawn_blocking(move || {
            backend.set_secret(&slot, &RedactedSecret::new(serialized))
        })
        .await
        .map_err(|e| AuthError::CredentialStoreError(format!("join error: {e}")))?
        .map_err(|e| AuthError::CredentialStoreError(e.message))?;
        self.update_cache(&credentials);
        Ok(())
    }

    async fn clear(&self) -> Result<(), AuthError> {
        let backend = Arc::clone(&self.backend);
        let slot = self.slot();
        tokio::task::spawn_blocking(move || backend.delete_secret(&slot))
            .await
            .map_err(|e| AuthError::CredentialStoreError(format!("join error: {e}")))?
            .map_err(|e| AuthError::CredentialStoreError(e.message))?;
        self.clear_cache();
        Ok(())
    }

    async fn on_refresh_token_rejected(
        &self,
        rejected_credentials: &StoredCredentials,
    ) -> Result<(), AuthError> {
        // Always read authoritative backend state (bypassing cache) for CAS check.
        let Some(current) = self.load_from_backend(false).await? else {
            return Ok(());
        };
        // CAS guard (I3): only clear if the stored refresh token still matches the rejected one.
        let rejected_rt = Self::extract_refresh_token(rejected_credentials);
        let current_rt = Self::extract_refresh_token(&current);
        if rejected_rt.is_some() && rejected_rt == current_rt {
            self.clear_cache();
            self.clear().await?;
        } else {
            self.update_cache(&current);
        }
        Ok(())
    }

    async fn acquire_refresh_guard(&self) -> Result<Option<CredentialRefreshGuard>, AuthError> {
        let lock_path = self.paths.refresh_lock_file(&self.profile_key);
        let file = tokio::task::spawn_blocking(move || acquire_exclusive_lock(&lock_path))
            .await
            .map_err(|e| AuthError::CredentialStoreError(format!("join error: {e}")))?
            .map_err(|e| AuthError::CredentialStoreError(e.message))?;
        // Invalidate in-memory cache while holding the lock so the upcoming refresh reads fresh state.
        self.clear_cache();
        Ok(Some(CredentialRefreshGuard::new(file)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::args::EncryptedKeySource;
    use crate::error::AppError;
    use crate::storage::credentials::EncryptedFileBackend;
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
        let other_store =
            ProfileCredentialStore::new("https://mcp.example.com#other", paths, backend);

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
        // Received 3580s ago with 3600s TTL -> 20s remaining (inside 30s refresh buffer).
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

        // Another process refreshes the token on disk.
        let refreshed = make_creds_with_expiry("tok-peer-new", "ref-new", 3600, Some(now));
        peer_store.save(refreshed).await.unwrap();

        // Reader sees cached token is inside refresh buffer -> reloads from backend and caches new token.
        let second = reader.load().await.unwrap().unwrap();
        assert_eq!(access_token_of(&second), "tok-peer-new");
        assert_eq!(counting.get_calls.load(Ordering::SeqCst), 2);

        // Subsequent loads hit the refreshed in-memory cache without touching backend.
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

        // Peer writes v2 while reader still has fresh v1 cached.
        let v2 = make_creds_with_expiry("tok-v2", "ref-v2", 3600, Some(now));
        peer.save(v2.clone()).await.unwrap();

        // Acquiring refresh guard MUST invalidate cache so the next load sees v2 from backend.
        let guard = reader.acquire_refresh_guard().await.unwrap();
        assert_eq!(
            access_token_of(&reader.load().await.unwrap().unwrap()),
            "tok-v2"
        );
        assert_eq!(counting.get_calls.load(Ordering::SeqCst), 2);
        drop(guard);

        // Peer writes v3; CAS rejection of stale v2 MUST bypass cache, preserve v3, and refresh cache.
        let v3 = make_creds_with_expiry("tok-v3", "ref-v3", 3600, Some(now));
        peer.save(v3.clone()).await.unwrap();
        reader.on_refresh_token_rejected(&v2).await.unwrap();
        assert_eq!(counting.get_calls.load(Ordering::SeqCst), 3);
        assert_eq!(
            access_token_of(&reader.load().await.unwrap().unwrap()),
            "tok-v3"
        );
        assert_eq!(counting.get_calls.load(Ordering::SeqCst), 3);

        // Matching rejection of current v3 clears both backend and cache.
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

        // Matching rejection fails on backend delete, but MUST NOT retain rejected token in cache.
        assert!(store.on_refresh_token_rejected(&rejected).await.is_err());
        assert_eq!(failing.get_calls.load(Ordering::SeqCst), 1);

        // Next load must miss cache and re-read from backend rather than serving the rejected token from RAM.
        let _ = store.load().await.unwrap();
        assert_eq!(failing.get_calls.load(Ordering::SeqCst), 2);
    }
}

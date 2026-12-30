use crate::error::{RedactedSecret, register_secret_in_sink};
use crate::paths::AppPaths;
use crate::storage::acquire_exclusive_lock;
use crate::storage::credentials::{CredentialBackend, auth_slot};
use crate::storage::sessions::SessionStore;
use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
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

    fn compute_expires_at(creds: &StoredCredentials) -> Option<DateTime<Utc>> {
        let resp = creds.token_response.as_ref()?;
        let val = serde_json::to_value(resp).ok()?;
        let expires_in = val.get("expires_in").and_then(|v| v.as_i64())?;
        if expires_in < 0 {
            return None;
        }
        let delta = ChronoDuration::try_seconds(expires_in)?;
        let base = creds
            .token_received_at
            .and_then(|ts| i64::try_from(ts).ok())
            .and_then(|ts| DateTime::<Utc>::from_timestamp(ts, 0))
            .unwrap_or_else(Utc::now);
        base.checked_add_signed(delta)
    }

    /// Best-effort sync of non-secret OAuth profile metadata (`expires_at`, `scopes`, `issuer`,
    /// `store_backend`) into `profiles.json` after token refresh or clear. Preserves `updated_at`
    /// so in-process token refreshes do not invalidate a live bridge's `config_fingerprint`, and
    /// skips non-OAuth grants (`bearer`/`exec`) if the profile was switched concurrently.
    async fn sync_profile_metadata_after_save(&self, creds: &StoredCredentials) {
        let paths = self.paths.clone();
        let key = self.profile_key.clone();
        let expires_at = Self::compute_expires_at(creds);
        let granted_scopes = creds.granted_scopes.clone();
        let issuer = creds.issuer.clone();
        let backend_name = self.backend.backend_name().to_string();
        let _ = tokio::task::spawn_blocking(move || {
            let store = SessionStore::new(paths);
            let _ = store.update_profile_if_present(&key, |meta| {
                if matches!(meta.grant.as_str(), "bearer" | "exec") {
                    return;
                }
                meta.expires_at = expires_at;
                if !granted_scopes.is_empty() {
                    meta.scopes = granted_scopes;
                }
                if issuer.is_some() {
                    meta.issuer = issuer;
                }
                meta.store_backend = backend_name;
            });
        })
        .await;
    }

    async fn sync_profile_metadata_after_clear(&self) {
        let paths = self.paths.clone();
        let key = self.profile_key.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let store = SessionStore::new(paths);
            let _ = store.update_profile_if_present(&key, |meta| {
                if matches!(meta.grant.as_str(), "bearer" | "exec") {
                    return;
                }
                meta.expires_at = None;
            });
        })
        .await;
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
        self.sync_profile_metadata_after_save(&credentials).await;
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
        self.sync_profile_metadata_after_clear().await;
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
#[path = "store_tests.rs"]
mod tests;

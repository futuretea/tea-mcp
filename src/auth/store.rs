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

/// Bridges `rmcp`'s `CredentialStore` trait onto `tea-mcp`'s `CredentialBackend`
/// with per-profile isolated OS refresh locks and CAS `invalid_grant` protection (I3).
pub struct ProfileCredentialStore {
    pub profile_key: String,
    pub paths: AppPaths,
    pub backend: Arc<dyn CredentialBackend>,
    secret_sink: Option<Arc<RwLock<Vec<String>>>>,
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
        }
    }

    pub fn with_secret_sink(mut self, sink: Arc<RwLock<Vec<String>>>) -> Self {
        self.secret_sink = Some(sink);
        self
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
}

#[async_trait]
impl CredentialStore for ProfileCredentialStore {
    async fn load(&self) -> Result<Option<StoredCredentials>, AuthError> {
        let backend = Arc::clone(&self.backend);
        let slot = self.slot();
        let raw = tokio::task::spawn_blocking(move || backend.get_secret(&slot))
            .await
            .map_err(|e| AuthError::CredentialStoreError(format!("join error: {e}")))?
            .map_err(|e| AuthError::CredentialStoreError(e.message))?;

        let Some(secret) = raw else {
            return Ok(None);
        };
        let creds: StoredCredentials = serde_json::from_str(secret.expose())
            .map_err(|e| AuthError::CredentialStoreError(format!("corrupted credentials: {e}")))?;
        self.record_tokens(&creds);
        Ok(Some(creds))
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
        .map_err(|e| AuthError::CredentialStoreError(e.message))
    }

    async fn clear(&self) -> Result<(), AuthError> {
        let backend = Arc::clone(&self.backend);
        let slot = self.slot();
        tokio::task::spawn_blocking(move || backend.delete_secret(&slot))
            .await
            .map_err(|e| AuthError::CredentialStoreError(format!("join error: {e}")))?
            .map_err(|e| AuthError::CredentialStoreError(e.message))
    }

    async fn on_refresh_token_rejected(
        &self,
        rejected_credentials: &StoredCredentials,
    ) -> Result<(), AuthError> {
        let Some(current) = self.load().await? else {
            return Ok(());
        };
        // CAS guard (I3): only clear if the stored refresh token still matches the rejected one.
        let rejected_rt = Self::extract_refresh_token(rejected_credentials);
        let current_rt = Self::extract_refresh_token(&current);
        if rejected_rt.is_some() && rejected_rt == current_rt {
            self.clear().await?;
        }
        Ok(())
    }

    async fn acquire_refresh_guard(&self) -> Result<Option<CredentialRefreshGuard>, AuthError> {
        let lock_path = self.paths.refresh_lock_file(&self.profile_key);
        let file = tokio::task::spawn_blocking(move || acquire_exclusive_lock(&lock_path))
            .await
            .map_err(|e| AuthError::CredentialStoreError(format!("join error: {e}")))?
            .map_err(|e| AuthError::CredentialStoreError(e.message))?;
        Ok(Some(CredentialRefreshGuard::new(file)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::args::EncryptedKeySource;
    use crate::storage::credentials::EncryptedFileBackend;
    use rmcp::transport::auth::OAuthTokenResponse;
    use tempfile::TempDir;

    fn make_creds(access: &str, refresh: &str) -> StoredCredentials {
        let token: OAuthTokenResponse = serde_json::from_value(serde_json::json!({
            "access_token": access,
            "token_type": "Bearer",
            "refresh_token": refresh,
            "expires_in": 3600
        }))
        .unwrap();
        StoredCredentials::new("client-1".into(), Some(token), vec![], None)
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
        let serialized =
            serde_json::to_value(after_stale.token_response.as_ref().unwrap()).unwrap();
        assert_eq!(serialized["access_token"], "tok-new");

        // Matching rejection for current new_creds MUST clear stored credentials.
        store.on_refresh_token_rejected(&new_creds).await.unwrap();
        assert!(store.load().await.unwrap().is_none());

        drop(guard);
        tokio::time::timeout(std::time::Duration::from_secs(2), contender)
            .await
            .expect("second acquirer must complete after first guard drops")
            .unwrap();
    }
}

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use url::Url;

use crate::auth::exec_protocol::{
    ExecCredentialAction, ExecCredentialRequest, ExecCredentialRequestSpec, ExecCredentialState,
    ExecResourceKind, ValidatedExecCredential, validate_authenticated_status,
};
use crate::auth::exec_spawn::{StderrRelayMode, invoke_exec_provider};
use crate::error::{AppError, ExitStatus, RedactedSecret, redact_text, register_secret_in_sink};
use crate::paths::AppPaths;
use crate::storage::acquire_exclusive_lock;
use crate::storage::credentials::{CredentialBackend, auth_slot};
use crate::storage::providers::{CredentialProviderRecord, ProviderStore};
use crate::storage::sessions::{AuthProfileMeta, SessionStore};

pub const GRANT_EXEC: &str = "exec";
pub const EXEC_EXPIRY_LEEWAY_SECS: i64 = 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredExecCredential {
    kind: String,
    provider: String,
    credential: ValidatedExecCredential,
}

pub fn infer_resource_kind(resource_url: &str) -> ExecResourceKind {
    let trimmed = resource_url.trim_end_matches('/');
    if trimmed.ends_with("/v0.1/servers") {
        ExecResourceKind::Registry
    } else {
        ExecResourceKind::McpServer
    }
}

pub(crate) fn origin_of(url: &str) -> String {
    Url::parse(url)
        .map(|u| u.origin().ascii_serialization())
        .unwrap_or_else(|_| url.to_string())
}

fn is_expiring(expires_at: Option<DateTime<Utc>>) -> bool {
    let Some(exp) = expires_at else {
        return false;
    };
    Utc::now() + ChronoDuration::seconds(EXEC_EXPIRY_LEEWAY_SECS) >= exp
}

fn register_exec_secrets(
    sink: Option<&Arc<StdRwLock<Vec<String>>>>,
    cred: &ValidatedExecCredential,
) {
    let Some(sink) = sink else {
        return;
    };
    for secret in cred.collect_secret_values() {
        register_secret_in_sink(sink, &secret);
    }
}

pub fn exec_needs_auth_error(
    resource_url: &str,
    profile_name: &str,
    provider_name: &str,
    detail: Option<&str>,
    hint_override: Option<&str>,
) -> AppError {
    let profile_flag = if profile_name == "default" {
        String::new()
    } else {
        format!(" --profile {profile_name}")
    };
    let default_hint = format!(
        "Run `tea-mcp auth login {resource_url}{profile_flag} --grant exec --provider {provider_name}`."
    );
    let message = detail
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| redact_text(s, &[]))
        .unwrap_or_else(|| {
            format!(
                "Credential provider `{provider_name}` requires interactive login for `{resource_url}`."
            )
        });
    let hint = hint_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| redact_text(s, &[]))
        .unwrap_or(default_hint);
    AppError {
        exit: ExitStatus::Auth,
        category: "needs_auth".into(),
        message,
        retryable: false,
        hint: Some(hint),
    }
}

pub(crate) async fn save_exec_credential_to_vault(
    profile_key: &str,
    provider_name: &str,
    cred: &ValidatedExecCredential,
    backend: Arc<dyn CredentialBackend>,
) -> Result<(), AppError> {
    let payload = StoredExecCredential {
        kind: GRANT_EXEC.to_string(),
        provider: provider_name.to_string(),
        credential: cred.clone(),
    };
    let encoded = serde_json::to_string(&payload)
        .map_err(|e| AppError::server(format!("Failed to serialize exec credential: {e}"), None))?;
    let slot = auth_slot(profile_key);
    tokio::task::spawn_blocking(move || backend.set_secret(&slot, &RedactedSecret::new(encoded)))
        .await
        .map_err(|e| AppError::server(format!("join error: {e}"), None))??;
    Ok(())
}

async fn load_exec_credential_from_vault(
    profile_key: &str,
    expected_provider: &str,
    backend: Arc<dyn CredentialBackend>,
) -> Result<Option<ValidatedExecCredential>, AppError> {
    let slot = auth_slot(profile_key);
    let raw = tokio::task::spawn_blocking(move || backend.get_secret(&slot))
        .await
        .map_err(|e| AppError::server(format!("join error: {e}"), None))??;
    let Some(secret) = raw else {
        return Ok(None);
    };
    let parsed: StoredExecCredential = match serde_json::from_str(secret.expose()) {
        Ok(p) => p,
        Err(_) => return Ok(None),
    };
    if parsed.kind != GRANT_EXEC || parsed.provider != expected_provider {
        return Ok(None);
    }
    Ok(Some(parsed.credential))
}

pub(crate) async fn delete_exec_credential_from_vault(
    profile_key: &str,
    backend: Arc<dyn CredentialBackend>,
) {
    let slot = auth_slot(profile_key);
    let _ = tokio::task::spawn_blocking(move || backend.delete_secret(&slot)).await;
}

pub fn load_registered_provider(
    paths: &AppPaths,
    provider_name: &str,
) -> Result<CredentialProviderRecord, AppError> {
    let trimmed = provider_name.trim();
    ProviderStore::new(paths.clone())
        .get(trimmed)?
        .ok_or_else(|| {
            AppError::not_found(
                format!("Credential provider `{trimmed}` not found."),
                Some(format!(
                    "Register it first with `tea-mcp auth provider add {trimmed} --command <binary>`."
                )),
            )
        })
}

pub struct ExecCredentialRuntime {
    paths: AppPaths,
    backend: Arc<dyn CredentialBackend>,
    provider: CredentialProviderRecord,
    profile_key: String,
    resource_url: String,
    profile_name: String,
    resource_kind: ExecResourceKind,
    scopes: Vec<String>,
    insecure: bool,
    vault_backed: AtomicBool,
    secret_sink: Option<Arc<StdRwLock<Vec<String>>>>,
    mem_cache: Mutex<Option<ValidatedExecCredential>>,
}

impl ExecCredentialRuntime {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        paths: AppPaths,
        backend: Arc<dyn CredentialBackend>,
        provider: CredentialProviderRecord,
        profile_key: String,
        resource_url: String,
        profile_name: String,
        scopes: Vec<String>,
        insecure: bool,
        vault_backed: bool,
        secret_sink: Option<Arc<StdRwLock<Vec<String>>>>,
    ) -> Self {
        let resource_kind = infer_resource_kind(&resource_url);
        Self {
            paths,
            backend,
            provider,
            profile_key,
            resource_url,
            profile_name,
            resource_kind,
            scopes,
            insecure,
            vault_backed: AtomicBool::new(vault_backed),
            secret_sink,
            mem_cache: Mutex::new(None),
        }
    }

    pub fn provider_name(&self) -> &str {
        &self.provider.name
    }

    pub async fn resolve_headers(&self) -> Result<BTreeMap<String, RedactedSecret>, AppError> {
        {
            let guard = self.mem_cache.lock().await;
            if let Some(cached) = guard.as_ref()
                && (cached.cacheable || cached.expires_at.is_some())
                && !is_expiring(cached.expires_at)
            {
                register_exec_secrets(self.secret_sink.as_ref(), cached);
                return cached.into_http_headers();
            }
        }

        let mut had_expired = false;
        if self.vault_backed.load(Ordering::Acquire)
            && let Some(vault_cred) = load_exec_credential_from_vault(
                &self.profile_key,
                &self.provider.name,
                Arc::clone(&self.backend),
            )
            .await?
        {
            if !is_expiring(vault_cred.expires_at) {
                register_exec_secrets(self.secret_sink.as_ref(), &vault_cred);
                let headers = vault_cred.into_http_headers()?;
                *self.mem_cache.lock().await = Some(vault_cred);
                return Ok(headers);
            }
            had_expired = true;
        }

        let previous_error = had_expired.then(|| "expired".to_string());
        self.refresh_from_plugin(previous_error, false).await
    }

    pub async fn invalidate(&self) {
        *self.mem_cache.lock().await = None;
        if self.vault_backed.load(Ordering::Acquire) {
            delete_exec_credential_from_vault(&self.profile_key, Arc::clone(&self.backend)).await;
        }
    }

    pub async fn invalidate_and_refresh_on_unauthorized(
        &self,
    ) -> Result<Option<BTreeMap<String, RedactedSecret>>, AppError> {
        self.invalidate().await;
        match self
            .refresh_from_plugin(Some("unauthorized".to_string()), true)
            .await
        {
            Ok(headers) => Ok(Some(headers)),
            Err(err) if err.category == "needs_auth" => Ok(None),
            Err(err) => Err(err),
        }
    }

    async fn refresh_from_plugin(
        &self,
        previous_error: Option<String>,
        force_invoke: bool,
    ) -> Result<BTreeMap<String, RedactedSecret>, AppError> {
        let lock_path = self.paths.refresh_lock_file(&self.profile_key);
        let _lock = tokio::task::spawn_blocking(move || acquire_exclusive_lock(&lock_path))
            .await
            .map_err(|e| AppError::server(format!("join error: {e}"), None))??;

        if !force_invoke
            && self.vault_backed.load(Ordering::Acquire)
            && let Some(vault_cred) = load_exec_credential_from_vault(
                &self.profile_key,
                &self.provider.name,
                Arc::clone(&self.backend),
            )
            .await?
            && !is_expiring(vault_cred.expires_at)
        {
            register_exec_secrets(self.secret_sink.as_ref(), &vault_cred);
            let headers = vault_cred.into_http_headers()?;
            *self.mem_cache.lock().await = Some(vault_cred);
            return Ok(headers);
        }

        let request = ExecCredentialRequest::new(
            ExecCredentialAction::Get,
            ExecCredentialRequestSpec {
                resource_url: self.resource_url.clone(),
                origin: origin_of(&self.resource_url),
                profile: self.profile_name.clone(),
                resource_kind: self.resource_kind,
                interactive: false,
                no_open: true,
                progress_jsonl: false,
                insecure: self.insecure,
                timeout_secs: self.provider.timeout_secs,
                scopes: self.scopes.clone(),
                config: self.provider.config.clone(),
                previous_error,
            },
        );
        let resp = invoke_exec_provider(
            &self.provider,
            &request,
            Duration::from_secs(self.provider.timeout_secs.max(1)),
            StderrRelayMode::BufferOnly,
        )
        .await?;
        self.apply_refresh_response(resp).await
    }

    async fn apply_refresh_response(
        &self,
        resp: crate::auth::exec_protocol::ExecCredentialResponse,
    ) -> Result<BTreeMap<String, RedactedSecret>, AppError> {
        match resp.status.state {
            ExecCredentialState::Authenticated => {
                let validated = validate_authenticated_status(&self.provider.name, &resp.status)?;
                register_exec_secrets(self.secret_sink.as_ref(), &validated);
                let headers = validated.into_http_headers()?;
                if validated.cacheable {
                    save_exec_credential_to_vault(
                        &self.profile_key,
                        &self.provider.name,
                        &validated,
                        Arc::clone(&self.backend),
                    )
                    .await?;
                    self.vault_backed.store(true, Ordering::Release);
                    self.upsert_profile_metadata_after_refresh(&validated);
                    *self.mem_cache.lock().await = Some(validated);
                } else {
                    if self.vault_backed.swap(false, Ordering::AcqRel) {
                        delete_exec_credential_from_vault(
                            &self.profile_key,
                            Arc::clone(&self.backend),
                        )
                        .await;
                    }
                    *self.mem_cache.lock().await = validated.expires_at.map(|_| validated);
                }
                Ok(headers)
            }
            ExecCredentialState::NeedsLogin => {
                if self.vault_backed.load(Ordering::Acquire) {
                    delete_exec_credential_from_vault(&self.profile_key, Arc::clone(&self.backend))
                        .await;
                }
                *self.mem_cache.lock().await = None;
                Err(exec_needs_auth_error(
                    &self.resource_url,
                    &self.profile_name,
                    &self.provider.name,
                    resp.status.message.as_deref(),
                    resp.status.hint.as_deref(),
                ))
            }
            ExecCredentialState::Error | ExecCredentialState::LoggedOut => {
                let msg = resp
                    .status
                    .message
                    .as_deref()
                    .map(|m| redact_text(m, &[]))
                    .unwrap_or_else(|| {
                        format!(
                            "Credential provider `{}` failed to acquire credentials.",
                            self.provider.name
                        )
                    });
                Err(AppError::auth(msg, resp.status.hint))
            }
        }
    }

    fn upsert_profile_metadata_after_refresh(&self, validated: &ValidatedExecCredential) {
        let store = SessionStore::new(self.paths.clone());
        let key = self.profile_key.clone();
        let exp = validated.expires_at;
        let account = validated.account.clone();
        let backend_name = self.backend.backend_name().to_string();
        let effective_scopes = if validated.scopes.is_empty() {
            self.scopes.clone()
        } else {
            validated.scopes.clone()
        };
        let _ = store.update_profiles(|reg| {
            let now = Utc::now();
            if let Some(meta) = reg.profiles.get_mut(&key) {
                meta.expires_at = exp;
                if account.is_some() {
                    meta.account = account;
                }
                if !effective_scopes.is_empty() {
                    meta.scopes = effective_scopes;
                }
                meta.store_backend = backend_name;
                meta.updated_at = now;
            } else {
                reg.profiles.insert(
                    key.clone(),
                    AuthProfileMeta {
                        key,
                        profile: self.profile_name.clone(),
                        server_url: self.resource_url.clone(),
                        issuer: None,
                        grant: GRANT_EXEC.to_string(),
                        provider: Some(self.provider.name.clone()),
                        account,
                        scopes: effective_scopes,
                        expires_at: exp,
                        store_backend: backend_name,
                        updated_at: now,
                    },
                );
            }
            Ok(())
        });
    }
}

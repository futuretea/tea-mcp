use std::sync::Arc;

use rmcp::transport::auth::AuthorizationManager;

use crate::auth::bearer::{
    self, GRANT_BEARER, canonical_profile_key, is_local_credential_store_error,
    resolve_profile_target,
};
use crate::auth::exec_provider::{
    ExecCredentialRuntime, GRANT_EXEC, exec_needs_auth_error, load_registered_provider,
};
use crate::auth::store::ProfileCredentialStore;
use crate::error::{AppError, ExitStatus, RedactedSecret};
use crate::paths::AppPaths;
use crate::storage::credentials::CredentialBackend;
use crate::storage::sessions::SessionStore;

pub enum ResolvedRuntimeAuth {
    OAuth(Box<AuthorizationManager>),
    Bearer(RedactedSecret),
    Exec(Arc<ExecCredentialRuntime>),
}

pub(crate) async fn new_auth_manager(
    server_url: &str,
    insecure: bool,
) -> Result<AuthorizationManager, AppError> {
    let mut mgr = AuthorizationManager::new_allowing_private_addresses(server_url)
        .await
        .map_err(|e| AppError::auth(format!("Failed to initialize OAuth manager: {e}"), None))?;

    if insecure {
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .connect_timeout(std::time::Duration::from_secs(10))
            .timeout(std::time::Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| {
                AppError::network(
                    "tls",
                    format!("Failed to build HTTP client: {e}"),
                    false,
                    None,
                )
            })?;
        mgr.with_client(client)
            .map_err(|e| AppError::auth(format!("Failed to configure HTTP client: {e}"), None))?;
    }
    Ok(mgr)
}

pub async fn build_runtime_auth(
    server_url: &str,
    profile: &str,
    paths: &AppPaths,
    backend: Arc<dyn CredentialBackend>,
    insecure: bool,
    secret_sink: Option<Arc<std::sync::RwLock<Vec<String>>>>,
) -> Result<Option<ResolvedRuntimeAuth>, AppError> {
    let profiles = SessionStore::new(paths.clone()).load_profiles()?;
    if let Some(target) = resolve_profile_target(server_url, profile, &profiles)? {
        if target.grant == GRANT_BEARER {
            return bearer::load_bearer_credential(&target.key, backend, secret_sink)
                .await
                .map(|opt| opt.map(ResolvedRuntimeAuth::Bearer));
        }
        if target.grant == GRANT_EXEC {
            let provider_name = target.provider.as_deref().ok_or_else(|| {
                AppError::auth(
                    format!(
                        "Exec auth profile `{}` is missing its credential provider binding.",
                        target.key
                    ),
                    Some(format!(
                        "Re-authenticate with `tea-mcp auth login {} --grant exec --provider <name>`.",
                        target.server_url
                    )),
                )
            })?;
            let provider = load_registered_provider(paths, provider_name)?;
            let meta = profiles.profiles.get(&target.key);
            let scopes = meta.map(|m| m.scopes.clone()).unwrap_or_default();
            let vault_backed = meta.is_none_or(|m| !m.store_backend.starts_with("exec:"));
            let runtime = Arc::new(ExecCredentialRuntime::new(
                paths.clone(),
                backend,
                provider,
                target.key,
                target.server_url,
                target.profile,
                scopes,
                insecure,
                vault_backed,
                secret_sink,
            ));
            return Ok(Some(ResolvedRuntimeAuth::Exec(runtime)));
        }
        return build_runtime_auth_manager(
            &target.server_url,
            &target.profile,
            paths,
            backend,
            insecure,
            secret_sink,
        )
        .await
        .map(|opt| opt.map(|mgr| ResolvedRuntimeAuth::OAuth(Box::new(mgr))));
    }
    build_runtime_auth_manager(server_url, profile, paths, backend, insecure, secret_sink)
        .await
        .map(|opt| opt.map(|mgr| ResolvedRuntimeAuth::OAuth(Box::new(mgr))))
}

pub async fn build_runtime_auth_manager(
    server_url: &str,
    profile: &str,
    paths: &AppPaths,
    backend: Arc<dyn CredentialBackend>,
    insecure: bool,
    secret_sink: Option<Arc<std::sync::RwLock<Vec<String>>>>,
) -> Result<Option<AuthorizationManager>, AppError> {
    let profile_key = canonical_profile_key(server_url, profile)?;
    let mut manager = new_auth_manager(server_url, insecure).await?;
    let mut store = ProfileCredentialStore::new(&profile_key, paths.clone(), Arc::clone(&backend));
    if let Some(sink) = secret_sink {
        store = store.with_secret_sink(sink);
    }
    manager.set_credential_store(store);
    let loaded = manager.initialize_from_store().await.map_err(|e| {
        AppError::auth(
            format!("Failed to load OAuth credentials for profile `{profile}`: {e}"),
            Some(format!(
                "Re-authenticate: `tea-mcp auth login {server_url} --profile {profile}`."
            )),
        )
    })?;
    if loaded { Ok(Some(manager)) } else { Ok(None) }
}

const AUTH_CHALLENGE_MARKERS: &[&str] = &[
    "401",
    "unauthorized",
    "www-authenticate",
    "authrequired",
    "auth required",
    "auth error",
    "authorization failed",
    "mcp authentication failed",
    "no stored",
    "requires oauth",
    "authentication required",
    "invalid_token",
    "invalid_grant",
    "token expired",
];

pub fn map_http_needs_auth(
    err: AppError,
    url: &str,
    profile_name: &str,
    provider_name: Option<&str>,
) -> AppError {
    if err.exit != ExitStatus::Auth || err.category == "needs_auth" {
        return err;
    }
    let lower = err.message.to_ascii_lowercase();
    if is_local_credential_store_error(&lower) {
        return err;
    }
    if !AUTH_CHALLENGE_MARKERS
        .iter()
        .any(|needle| lower.contains(needle))
    {
        return err;
    }
    if let Some(provider) = provider_name {
        return exec_needs_auth_error(url, profile_name, provider, None, None);
    }
    let bearer_target = url::Url::parse(url)
        .ok()
        .map(|u| u.origin().ascii_serialization())
        .unwrap_or_else(|| url.to_string());
    let profile_flag = if profile_name == "default" {
        String::new()
    } else {
        format!(" --profile {profile_name}")
    };
    AppError {
        exit: ExitStatus::Auth,
        category: "needs_auth".into(),
        message: format!(
            "MCP server `{url}` requires authentication for profile `{profile_name}`."
        ),
        retryable: false,
        hint: Some(format!(
            "Run `tea-mcp auth login {url}{profile_flag}` (OAuth 2.1) or `printf '%s' \"$TOKEN\" | tea-mcp auth login {bearer_target}{profile_flag} --token-stdin --grant bearer` (API key)."
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn needs_auth_hint_supports_oauth_and_bearer_without_false_redaction() {
        let mapped = map_http_needs_auth(
            AppError::auth("401 Unauthorized", None),
            "https://obot.example.com/mcp-connect/vmcp1abc",
            "default",
            None,
        );
        assert_eq!(mapped.category, "needs_auth");
        let rendered = mapped.render_stderr(true, &[]);
        assert!(rendered.contains("auth login https://obot.example.com/mcp-connect/vmcp1abc"));
        assert!(
            rendered.contains("auth login https://obot.example.com --token-stdin --grant bearer")
        );
        assert!(!rendered.contains("[REDACTED]"));
    }

    #[test]
    fn needs_auth_hint_prefers_exec_provider_when_bound() {
        let mapped = map_http_needs_auth(
            AppError::auth("401 Unauthorized", None),
            "https://obot.example.com/mcp-connect/vmcp1abc",
            "work",
            Some("corp"),
        );
        assert_eq!(mapped.category, "needs_auth");
        let rendered = mapped.render_stderr(true, &[]);
        assert!(rendered.contains(
            "auth login https://obot.example.com/mcp-connect/vmcp1abc --profile work --grant exec --provider corp"
        ));
    }
}

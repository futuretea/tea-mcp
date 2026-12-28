use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;

use crate::auth::exec_protocol::{
    ExecCredentialAction, ExecCredentialRequest, ExecCredentialRequestSpec, ExecCredentialResponse,
    ExecCredentialState, ValidatedExecCredential, validate_authenticated_status,
};
use crate::auth::exec_provider::{
    GRANT_EXEC, delete_exec_credential_from_vault, exec_needs_auth_error, infer_resource_kind,
    load_registered_provider, origin_of, save_exec_credential_to_vault,
};
use crate::auth::exec_spawn::{StderrRelayMode, allow_loopback_http_for_url, invoke_exec_provider};
use crate::cli::AuthLoginArgs;
use crate::error::{AppError, redact_text};
use crate::paths::AppPaths;
use crate::storage::credentials::CredentialBackend;
use crate::storage::providers::{CredentialProviderRecord, ProviderStore};
use crate::storage::sessions::{AuthProfileMeta, SessionStore};

fn extract_login_credential(
    provider_name: &str,
    server_url: &str,
    profile: &str,
    resp: ExecCredentialResponse,
) -> Result<ValidatedExecCredential, AppError> {
    match resp.status.state {
        ExecCredentialState::Authenticated => {
            validate_authenticated_status(provider_name, &resp.status)
        }
        ExecCredentialState::NeedsLogin => Err(exec_needs_auth_error(
            server_url,
            profile,
            provider_name,
            resp.status.message.as_deref(),
            resp.status.hint.as_deref(),
        )),
        ExecCredentialState::Error | ExecCredentialState::LoggedOut => {
            let msg = resp
                .status
                .message
                .as_deref()
                .map(|m| redact_text(m, &[]))
                .unwrap_or_else(|| format!("Credential provider `{provider_name}` login failed."));
            Err(AppError::auth(msg, resp.status.hint))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn persist_exec_login_result(
    provider: &CredentialProviderRecord,
    server_url: String,
    profile_key: String,
    profile_name: String,
    requested_scopes: Vec<String>,
    validated: ValidatedExecCredential,
    backend: Arc<dyn CredentialBackend>,
    sessions: &SessionStore,
) -> Result<AuthProfileMeta, AppError> {
    if validated.cacheable {
        save_exec_credential_to_vault(
            &profile_key,
            &provider.name,
            &validated,
            Arc::clone(&backend),
        )
        .await?;
    } else if sessions
        .load_profiles()
        .ok()
        .and_then(|reg| reg.profiles.get(&profile_key).cloned())
        .is_some_and(|meta| !meta.store_backend.starts_with("exec:"))
    {
        delete_exec_credential_from_vault(&profile_key, Arc::clone(&backend)).await;
    }

    let effective_scopes = if validated.scopes.is_empty() {
        requested_scopes
    } else {
        validated.scopes
    };
    let meta = AuthProfileMeta {
        key: profile_key.clone(),
        profile: profile_name,
        server_url,
        issuer: None,
        grant: GRANT_EXEC.to_string(),
        provider: Some(provider.name.clone()),
        account: validated.account,
        scopes: effective_scopes,
        expires_at: validated.expires_at,
        store_backend: if validated.cacheable {
            backend.backend_name().to_string()
        } else {
            format!("exec:{}", provider.name)
        },
        updated_at: Utc::now(),
    };
    let meta_clone = meta.clone();
    sessions.update_profiles(|reg| {
        reg.profiles.insert(profile_key, meta_clone);
        Ok(())
    })?;
    Ok(meta)
}

#[allow(clippy::too_many_arguments)]
pub async fn run_exec_login(
    args: &AuthLoginArgs,
    server_url: String,
    profile_key: String,
    paths: &AppPaths,
    backend: Arc<dyn CredentialBackend>,
    sessions: &SessionStore,
    insecure: bool,
) -> Result<AuthProfileMeta, AppError> {
    let provider_name = args
        .provider
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AppError::usage(
                "`--grant exec` requires `--provider <name>`.",
                Some(
                    "Register a provider with `tea-mcp auth provider add <name> --command <bin>` first."
                        .into(),
                ),
            )
        })?;
    let provider = load_registered_provider(paths, provider_name)?;
    let scopes: Vec<String> = args
        .scope
        .as_deref()
        .map(|s| s.split_whitespace().map(ToString::to_string).collect())
        .unwrap_or_default();
    let request = ExecCredentialRequest::new(
        ExecCredentialAction::Login,
        ExecCredentialRequestSpec {
            resource_url: server_url.clone(),
            origin: origin_of(&server_url),
            profile: args.profile.clone(),
            resource_kind: infer_resource_kind(&server_url),
            interactive: true,
            no_open: args.no_open,
            progress_jsonl: args.progress_jsonl,
            insecure,
            timeout_secs: provider.login_timeout_secs,
            scopes: scopes.clone(),
            config: provider.config.clone(),
            previous_error: None,
        },
    );
    let stderr_mode = if args.progress_jsonl {
        StderrRelayMode::RelayProgressJsonl {
            allow_loopback_http: allow_loopback_http_for_url(&server_url),
        }
    } else {
        StderrRelayMode::RelayText
    };
    let resp = invoke_exec_provider(
        &provider,
        &request,
        Duration::from_secs(provider.login_timeout_secs.max(5)),
        stderr_mode,
    )
    .await?;
    let validated = extract_login_credential(&provider.name, &server_url, &args.profile, resp)?;
    persist_exec_login_result(
        &provider,
        server_url,
        profile_key,
        args.profile.clone(),
        scopes,
        validated,
        backend,
        sessions,
    )
    .await
}

pub async fn run_exec_logout(
    paths: &AppPaths,
    provider_name: &str,
    server_url: &str,
    profile_name: &str,
    insecure: bool,
) -> Result<bool, AppError> {
    let Some(provider) = ProviderStore::new(paths.clone()).get(provider_name)? else {
        return Ok(false);
    };
    let request = ExecCredentialRequest::new(
        ExecCredentialAction::Logout,
        ExecCredentialRequestSpec {
            resource_url: server_url.to_string(),
            origin: origin_of(server_url),
            profile: profile_name.to_string(),
            resource_kind: infer_resource_kind(server_url),
            interactive: false,
            no_open: true,
            progress_jsonl: false,
            insecure,
            timeout_secs: provider.timeout_secs,
            scopes: vec![],
            config: provider.config.clone(),
            previous_error: None,
        },
    );
    let resp = invoke_exec_provider(
        &provider,
        &request,
        Duration::from_secs(provider.timeout_secs.max(1)),
        StderrRelayMode::BufferOnly,
    )
    .await?;
    Ok(resp
        .status
        .removed
        .unwrap_or(resp.status.state == ExecCredentialState::LoggedOut))
}

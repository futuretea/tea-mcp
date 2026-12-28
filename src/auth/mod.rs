pub mod bearer;
mod callback;
pub mod store;

pub use bearer::{
    GRANT_BEARER, ResolvedProfileTarget, is_local_credential_store_error, origin_root_profile_key,
    resolve_profile_target,
};

#[cfg(test)]
use crate::auth::callback::parse_redirect_url_query;
use crate::auth::callback::{await_oauth_callback, bind_oauth_callback_listener};
use crate::auth::store::ProfileCredentialStore;
use crate::cli::args::{CredentialStoreChoice, PromptGate};
use crate::cli::{AuthGrant, AuthLoginArgs};
use crate::config::normalize_server_url;
use crate::error::{AppError, RedactedSecret, redact_text};
use crate::paths::AppPaths;
use crate::storage::credentials::CredentialBackend;
use crate::storage::sessions::{AuthProfileMeta, SessionStore};
pub use callback::is_loopback_host;
use chrono::{Duration, Utc};
use rmcp::transport::auth::{
    AuthorizationManager, AuthorizationMetadata, AuthorizationRequest, AuthorizationSession,
    ClientCredentialsConfig, CredentialStore, JwtSigningAlgorithm, StoredCredentials,
};
use std::collections::HashMap;
use std::sync::Arc;
use url::Url;

/// Canonical profile key binding a profile strictly to `(origin + path, profile_name)`.
pub fn canonical_profile_key(server_url: &str, profile: &str) -> Result<String, AppError> {
    let normalized = normalize_server_url(server_url)?;
    let url =
        Url::parse(&normalized).map_err(|e| AppError::usage(format!("Invalid URL: {e}"), None))?;
    let origin = url.origin().ascii_serialization();
    let path = url.path().trim_end_matches('/');
    Ok(format!("{origin}{path}#{profile}"))
}

fn parse_jwt_alg(raw: &str) -> Result<JwtSigningAlgorithm, AppError> {
    match raw.to_ascii_uppercase().as_str() {
        "RS256" => Ok(JwtSigningAlgorithm::RS256),
        "RS384" => Ok(JwtSigningAlgorithm::RS384),
        "RS512" => Ok(JwtSigningAlgorithm::RS512),
        "ES256" => Ok(JwtSigningAlgorithm::ES256),
        "ES384" => Ok(JwtSigningAlgorithm::ES384),
        other => Err(AppError::usage(
            format!("Unsupported JWT signing algorithm `{other}`."),
            Some("Supported algorithms: RS256, RS384, RS512, ES256, ES384.".into()),
        )),
    }
}

fn extract_expires_at(
    token: &rmcp::transport::auth::OAuthTokenResponse,
) -> Option<chrono::DateTime<Utc>> {
    let val = serde_json::to_value(token).ok()?;
    let secs = val.get("expires_in").and_then(|v| v.as_i64())?;
    Some(Utc::now() + Duration::seconds(secs))
}

pub fn validate_authorization_url(raw: &str, allow_loopback_http: bool) -> Result<Url, AppError> {
    let parsed = Url::parse(raw).map_err(|e| {
        AppError::auth(
            format!("Authorization server returned malformed authorization URL: {e}"),
            None,
        )
    })?;
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if allow_loopback_http && parsed.host_str().is_some_and(is_loopback_host) => {
            Ok(parsed)
        }
        other => Err(AppError::auth(
            format!("Refusing to open OAuth authorization URL with disallowed scheme `{other}`."),
            Some(
                "Authorization endpoints must use `https://` (or loopback `http://` in local dev)."
                    .into(),
            ),
        )),
    }
}

async fn new_auth_manager(
    server_url: &str,
    insecure: bool,
) -> Result<AuthorizationManager, AppError> {
    let mut mgr = AuthorizationManager::new_allowing_private_addresses(server_url)
        .await
        .map_err(|e| AppError::auth(format!("Failed to initialize OAuth manager: {e}"), None))?;

    if insecure {
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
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

fn redact_with_client_secret(raw: String, client_secret: Option<&RedactedSecret>) -> String {
    let secrets: Vec<&str> = client_secret.map(|s| vec![s.expose()]).unwrap_or_default();
    redact_text(&raw, &secrets)
}

fn build_client_credentials_config(
    args: &AuthLoginArgs,
    client_id: &str,
    server_url: &str,
    scopes: &[String],
    client_secret: Option<&RedactedSecret>,
) -> Result<ClientCredentialsConfig, AppError> {
    if let Some(key_path) = &args.client_key {
        let pem = std::fs::read(key_path).map_err(|e| {
            AppError::usage(
                format!(
                    "Failed to read `--client-key` `{}`: {e}",
                    key_path.display()
                ),
                Some("Check the private key PEM file path.".into()),
            )
        })?;
        let alg = parse_jwt_alg(&args.client_key_alg)?;
        Ok(ClientCredentialsConfig::PrivateKeyJwt {
            client_id: client_id.to_string(),
            signing_key: pem,
            signing_algorithm: alg,
            token_endpoint_audience: args.token_endpoint.clone(),
            scopes: scopes.to_vec(),
            resource: Some(server_url.to_string()),
        })
    } else {
        let secret = client_secret.ok_or_else(|| {
            AppError::usage(
                "`--grant client-credentials` requires a credential (`--client-secret-stdin`, `TEA_MCP_CLIENT_SECRET`, or `--client-key`).",
                Some("Pipe the secret via `--client-secret-stdin` or set `TEA_MCP_CLIENT_SECRET`.".into()),
            )
        })?;
        Ok(ClientCredentialsConfig::ClientSecret {
            client_id: client_id.to_string(),
            client_secret: secret.expose().to_string(),
            scopes: scopes.to_vec(),
            resource: Some(server_url.to_string()),
        })
    }
}

async fn run_client_credentials_grant(
    args: &AuthLoginArgs,
    server_url: &str,
    scopes: &[String],
    client_secret: Option<&RedactedSecret>,
    manager: &mut AuthorizationManager,
    cred_store: &ProfileCredentialStore,
) -> Result<(Option<String>, Option<chrono::DateTime<Utc>>, String), AppError> {
    let client_id = args.client_id.clone().ok_or_else(|| {
        AppError::usage(
            "`--grant client-credentials` requires `--client-id` (or `TEA_MCP_CLIENT_ID`).",
            Some(
                "Pass `--client-id <id>` with `--client-secret-stdin` or `--client-key <path>`."
                    .into(),
            ),
        )
    })?;

    if let Some(ep) = &args.token_endpoint {
        let mut additional = HashMap::new();
        additional.insert(
            "grant_types_supported".into(),
            serde_json::json!(["client_credentials"]),
        );
        let mut meta = AuthorizationMetadata::default();
        meta.authorization_endpoint = ep.clone();
        meta.token_endpoint = ep.clone();
        meta.additional_fields = additional;
        manager.set_metadata(meta);
    } else {
        let resolution = manager.resolve_metadata().await.map_err(|e| {
            AppError::auth(
                format!("Failed to discover OAuth metadata for `{server_url}`: {e}"),
                Some(
                    "Pass `--token-endpoint <url>` if the server does not publish discovery metadata."
                        .into(),
                ),
            )
        })?;
        manager.set_metadata(resolution.metadata);
    }

    let cc_config =
        build_client_credentials_config(args, &client_id, server_url, scopes, client_secret)?;
    manager
        .configure_client_credentials(&cc_config)
        .map_err(|e| {
            AppError::auth(format!("Failed to configure client-credentials: {e}"), None)
        })?;
    let token = manager
        .exchange_client_credentials(&cc_config)
        .await
        .map_err(|e| {
            let safe = redact_with_client_secret(format!("{e}"), client_secret);
            AppError::auth(
                format!("OAuth client-credentials token exchange failed: {safe}"),
                Some(
                    "Verify `--client-id`, secret/key, `--scope`, and server token endpoint."
                        .into(),
                ),
            )
        })?;
    let exp = extract_expires_at(&token);
    let received_at = Utc::now().timestamp().max(0) as u64;
    let stored = StoredCredentials::new(client_id, Some(token), scopes.to_vec(), Some(received_at));
    cred_store
        .save(stored)
        .await
        .map_err(|e| AppError::auth(format!("Failed to store credentials: {e}"), None))?;
    Ok((None, exp, "client-credentials".to_string()))
}

async fn run_authorization_code_grant(
    args: &AuthLoginArgs,
    server_url: &str,
    scopes: &[String],
    client_secret: Option<&RedactedSecret>,
    manager: AuthorizationManager,
) -> Result<(Option<String>, Option<chrono::DateTime<Utc>>, String), AppError> {
    run_authorization_code_grant_with_opener(
        args,
        server_url,
        scopes,
        client_secret,
        manager,
        |url| {
            let _ = open::that(url);
        },
    )
    .await
}

fn build_authorization_request(
    args: &AuthLoginArgs,
    redirect_uri: &str,
    scopes: &[String],
    client_secret: Option<&RedactedSecret>,
) -> AuthorizationRequest {
    let mut req = AuthorizationRequest::new(redirect_uri).with_client_name(&args.client_name);
    req = if !scopes.is_empty() {
        req.with_scopes(scopes.to_vec())
    } else {
        req.with_initial_scope_selection()
    };
    if let Some(cid) = &args.client_id {
        req = req.with_preregistered_client(cid);
    }
    if let Some(sec) = client_secret {
        req = req.with_client_secret(sec.expose());
    }
    if let Some(cimd) = &args.client_metadata_url {
        req = req.with_client_metadata_url(cimd);
    }
    req
}

async fn run_authorization_code_grant_with_opener<F>(
    args: &AuthLoginArgs,
    server_url: &str,
    scopes: &[String],
    client_secret: Option<&RedactedSecret>,
    mut manager: AuthorizationManager,
    open_browser: F,
) -> Result<(Option<String>, Option<chrono::DateTime<Utc>>, String), AppError>
where
    F: FnOnce(&str),
{
    let resolution = manager.resolve_metadata().await.map_err(|e| {
        AppError::auth(
            format!("Failed to discover OAuth metadata for `{server_url}`: {e}"),
            Some("Verify the server supports OAuth 2.1 discovery.".into()),
        )
    })?;
    let discovered_issuer = resolution.metadata.issuer.clone();
    manager.set_metadata(resolution.metadata);

    let (listener, redirect_uri) = bind_oauth_callback_listener(args).await?;
    let req = build_authorization_request(args, &redirect_uri, scopes, client_secret);

    let session = AuthorizationSession::new(manager, req)
        .await
        .map_err(|(_, e)| {
            let safe = redact_with_client_secret(format!("{e}"), client_secret);
            AppError::auth(
                format!("Failed to start OAuth authorization session: {safe}"),
                None,
            )
        })?;
    let auth_url = session.get_authorization_url().to_string();
    let allow_loopback_http = Url::parse(server_url)
        .ok()
        .and_then(|u| u.host_str().map(is_loopback_host))
        .unwrap_or(false);
    validate_authorization_url(&auth_url, allow_loopback_http)?;
    if args.progress_jsonl {
        let evt = serde_json::json!({
            "event": "authorization_url",
            "url": auth_url,
            "redirectUri": redirect_uri,
        });
        eprintln!("{evt}");
    } else {
        eprintln!("Open the following URL to authorize tea-mcp:\n  {auth_url}");
    }
    if !args.no_open {
        open_browser(&auth_url);
    }

    let cb = await_oauth_callback(listener, args.redirect_url_stdin).await?;
    if let Some(err_code) = cb.error {
        let desc = cb.error_description.unwrap_or_default();
        return Err(AppError::auth(
            format!("Authorization server returned `{err_code}`: {desc}"),
            Some("Retry `tea-mcp auth login` and approve the requested scopes.".into()),
        ));
    }
    let code = cb
        .code
        .ok_or_else(|| AppError::auth("OAuth callback missing `code` parameter.", None))?;
    let csrf = cb
        .state
        .ok_or_else(|| AppError::auth("OAuth callback missing `state` parameter.", None))?;
    let token = session
        .handle_callback_with_issuer(&code, &csrf, cb.iss.as_deref())
        .await
        .map_err(|e| {
            let safe = redact_with_client_secret(format!("{e}"), client_secret);
            AppError::auth(format!("OAuth callback exchange failed: {safe}"), None)
        })?;
    Ok((
        discovered_issuer,
        extract_expires_at(&token),
        "authorization-code".to_string(),
    ))
}

async fn probe_credential_backend(
    backend: &Arc<dyn CredentialBackend>,
    profile_key: &str,
) -> Result<(), AppError> {
    // Fail fast on unavailable credential backend BEFORE performing network auth (G-CRED-NO-SILENT-DOWNGRADE).
    let probe_backend = Arc::clone(backend);
    let probe_slot = crate::storage::credentials::auth_slot(profile_key);
    tokio::task::spawn_blocking(move || probe_backend.get_secret(&probe_slot))
        .await
        .map_err(|e| AppError::server(format!("join error: {e}"), None))??;
    Ok(())
}

pub struct AuthLoginSecrets {
    pub client_secret: Option<RedactedSecret>,
    pub bearer_token: Option<RedactedSecret>,
}

pub enum ResolvedRuntimeAuth {
    OAuth(Box<AuthorizationManager>),
    Bearer(RedactedSecret),
}

async fn run_bearer_login(
    args: &AuthLoginArgs,
    server_url: String,
    profile_key: String,
    backend: Arc<dyn CredentialBackend>,
    sessions: &SessionStore,
    bearer_token: Option<RedactedSecret>,
) -> Result<AuthProfileMeta, AppError> {
    let raw_token = bearer_token.ok_or_else(|| {
        AppError::usage(
            "`--grant bearer` requires a token via `--token-stdin` or `TEA_MCP_BEARER_TOKEN`.",
            Some("Pipe the token via `printf '%s' \"$TOKEN\" | tea-mcp auth login <url> --grant bearer --token-stdin`.".into()),
        )
    })?;
    let validated = bearer::validate_bearer_token(&raw_token)?;
    bearer::save_bearer_credential(&profile_key, &validated, Arc::clone(&backend)).await?;
    let meta = AuthProfileMeta {
        key: profile_key.clone(),
        profile: args.profile.clone(),
        server_url,
        issuer: None,
        grant: GRANT_BEARER.to_string(),
        scopes: vec![],
        expires_at: None,
        store_backend: backend.backend_name().to_string(),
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
async fn run_oauth_login(
    args: &AuthLoginArgs,
    server_url: String,
    profile_key: String,
    paths: &AppPaths,
    backend: Arc<dyn CredentialBackend>,
    sessions: &SessionStore,
    client_secret: Option<&RedactedSecret>,
    insecure: bool,
) -> Result<AuthProfileMeta, AppError> {
    let scopes: Vec<String> = args
        .scope
        .as_deref()
        .map(|s| s.split_whitespace().map(ToString::to_string).collect())
        .unwrap_or_default();

    let mut manager = new_auth_manager(&server_url, insecure).await?;
    let cred_store = ProfileCredentialStore::new(&profile_key, paths.clone(), Arc::clone(&backend));
    manager.set_credential_store(ProfileCredentialStore::new(
        &profile_key,
        paths.clone(),
        Arc::clone(&backend),
    ));

    let (issuer, expires_at, grant_label) = match args.grant {
        AuthGrant::ClientCredentials => {
            run_client_credentials_grant(
                args,
                &server_url,
                &scopes,
                client_secret,
                &mut manager,
                &cred_store,
            )
            .await?
        }
        AuthGrant::AuthorizationCode => {
            run_authorization_code_grant(args, &server_url, &scopes, client_secret, manager).await?
        }
        AuthGrant::Bearer => unreachable!(),
    };

    let meta = AuthProfileMeta {
        key: profile_key.clone(),
        profile: args.profile.clone(),
        server_url,
        issuer,
        grant: grant_label,
        scopes,
        expires_at,
        store_backend: backend.backend_name().to_string(),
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
pub async fn run_auth_login(
    args: &AuthLoginArgs,
    paths: &AppPaths,
    _store_choice: &CredentialStoreChoice,
    backend: Arc<dyn CredentialBackend>,
    sessions: &SessionStore,
    prompt_gate: PromptGate,
    secrets: AuthLoginSecrets,
    insecure: bool,
) -> Result<AuthProfileMeta, AppError> {
    if args.grant == AuthGrant::AuthorizationCode
        && !prompt_gate.allow_mediated_interactive(args.progress_jsonl && args.redirect_url_stdin)
    {
        return Err(AppError::usage(
            "`auth login --grant authorization-code` requires an interactive TTY for browser authorization.",
            Some("In non-interactive / CI environments, use `--grant client-credentials --client-id <id> --client-secret-stdin` (or `--client-key <pem>`), or `--grant bearer --token-stdin`.".into()),
        ));
    }

    let server_url = normalize_server_url(&args.server)?;
    let profile_key = canonical_profile_key(&server_url, &args.profile)?;
    probe_credential_backend(&backend, &profile_key).await?;

    if args.grant == AuthGrant::Bearer {
        return run_bearer_login(
            args,
            server_url,
            profile_key,
            backend,
            sessions,
            secrets.bearer_token,
        )
        .await;
    }

    run_oauth_login(
        args,
        server_url,
        profile_key,
        paths,
        backend,
        sessions,
        secrets.client_secret.as_ref(),
        insecure,
    )
    .await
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

#[cfg(test)]
mod tests;

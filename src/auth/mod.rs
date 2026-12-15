pub mod store;

use crate::auth::store::ProfileCredentialStore;
use crate::cli::args::{CredentialStoreChoice, PromptGate};
use crate::cli::{AuthGrant, AuthLoginArgs};
use crate::config::normalize_server_url;
use crate::error::{AppError, RedactedSecret, redact_text};
use crate::paths::AppPaths;
use crate::storage::credentials::CredentialBackend;
use crate::storage::sessions::{AuthProfileMeta, SessionStore};
use axum::Router;
use axum::extract::{Query, State};
use axum::response::Html;
use axum::routing::get;
use chrono::{Duration, Utc};
use rmcp::transport::auth::{
    AuthorizationManager, AuthorizationMetadata, AuthorizationRequest, AuthorizationSession,
    ClientCredentialsConfig, CredentialStore, JwtSigningAlgorithm, StoredCredentials,
};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{Mutex, oneshot};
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

pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed
        .parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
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
    let mut mgr = AuthorizationManager::new(server_url)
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

#[derive(Debug, Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    iss: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

type CallbackSender = Arc<Mutex<Option<oneshot::Sender<CallbackQuery>>>>;

async fn oauth_callback_handler(
    Query(q): Query<CallbackQuery>,
    State(tx): State<CallbackSender>,
) -> Html<&'static str> {
    if let Some(sender) = tx.lock().await.take() {
        let _ = sender.send(q);
    }
    Html(
        "<html><body><h2>tea-mcp authentication received.</h2><p>You may close this tab.</p></body></html>",
    )
}

#[allow(clippy::too_many_arguments)]
pub async fn run_auth_login(
    args: &AuthLoginArgs,
    paths: &AppPaths,
    _store_choice: &CredentialStoreChoice,
    backend: Arc<dyn CredentialBackend>,
    sessions: &SessionStore,
    prompt_gate: PromptGate,
    client_secret: Option<RedactedSecret>,
    insecure: bool,
) -> Result<AuthProfileMeta, AppError> {
    if args.grant == AuthGrant::AuthorizationCode && !prompt_gate.allow_interactive() {
        return Err(AppError::usage(
            "`auth login --grant authorization-code` requires an interactive TTY for browser authorization.",
            Some("In non-interactive / CI environments, use `--grant client-credentials --client-id <id> --client-secret-stdin` (or `--client-key <pem>`).".into()),
        ));
    }

    let server_url = normalize_server_url(&args.server)?;
    let profile_key = canonical_profile_key(&server_url, &args.profile)?;

    // Fail fast on unavailable credential backend BEFORE performing network auth (G-CRED-NO-SILENT-DOWNGRADE).
    {
        let probe_backend = Arc::clone(&backend);
        let probe_slot = crate::storage::credentials::auth_slot(&profile_key);
        tokio::task::spawn_blocking(move || probe_backend.get_secret(&probe_slot))
            .await
            .map_err(|e| AppError::server(format!("join error: {e}"), None))??;
    }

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
            let client_id = args.client_id.clone().ok_or_else(|| {
                AppError::usage(
                    "`--grant client-credentials` requires `--client-id` (or `TEA_MCP_CLIENT_ID`).",
                    Some("Pass `--client-id <id>` with `--client-secret-stdin` or `--client-key <path>`.".into()),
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
                        Some("Pass `--token-endpoint <url>` if the server does not publish discovery metadata.".into()),
                    )
                })?;
                manager.set_metadata(resolution.metadata);
            }

            let cc_config = if let Some(key_path) = &args.client_key {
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
                ClientCredentialsConfig::PrivateKeyJwt {
                    client_id: client_id.clone(),
                    signing_key: pem,
                    signing_algorithm: alg,
                    token_endpoint_audience: None,
                    scopes: scopes.clone(),
                    resource: Some(server_url.clone()),
                }
            } else {
                let secret = client_secret.as_ref().ok_or_else(|| {
                    AppError::usage(
                        "`--grant client-credentials` requires a credential (`--client-secret-stdin`, `TEA_MCP_CLIENT_SECRET`, or `--client-key`).",
                        Some("Pipe the secret via `--client-secret-stdin` or set `TEA_MCP_CLIENT_SECRET`.".into()),
                    )
                })?;
                ClientCredentialsConfig::ClientSecret {
                    client_id: client_id.clone(),
                    client_secret: secret.expose().to_string(),
                    scopes: scopes.clone(),
                    resource: Some(server_url.clone()),
                }
            };

            manager
                .configure_client_credentials(&cc_config)
                .map_err(|e| {
                    AppError::auth(format!("Failed to configure client-credentials: {e}"), None)
                })?;
            let token = manager
                .exchange_client_credentials(&cc_config)
                .await
                .map_err(|e| {
                    let secrets: Vec<&str> = client_secret
                        .as_ref()
                        .map(|s| vec![s.expose()])
                        .unwrap_or_default();
                    let safe = redact_text(&format!("{e}"), &secrets);
                    AppError::auth(
                        format!("OAuth client-credentials token exchange failed: {safe}"),
                        Some("Verify `--client-id`, secret/key, `--scope`, and server token endpoint.".into()),
                    )
                })?;
            let exp = extract_expires_at(&token);
            let received_at = Utc::now().timestamp().max(0) as u64;
            let stored =
                StoredCredentials::new(client_id, Some(token), scopes.clone(), Some(received_at));
            cred_store
                .save(stored)
                .await
                .map_err(|e| AppError::auth(format!("Failed to store credentials: {e}"), None))?;
            (None, exp, "client-credentials".to_string())
        }
        AuthGrant::AuthorizationCode => {
            let resolution = manager.resolve_metadata().await.map_err(|e| {
                AppError::auth(
                    format!("Failed to discover OAuth metadata for `{server_url}`: {e}"),
                    Some("Verify the server supports OAuth 2.1 discovery.".into()),
                )
            })?;
            let discovered_issuer = resolution.metadata.issuer.clone();
            manager.set_metadata(resolution.metadata);

            if !is_loopback_host(&args.callback_host) {
                return Err(AppError::usage(
                    format!(
                        "`--callback-host {}` must be a loopback address (127.0.0.1, ::1, or localhost).",
                        args.callback_host
                    ),
                    Some("Use `--callback-host 127.0.0.1` (default) per RFC 8252 §7.3.".into()),
                ));
            }
            let port = args.callback_port.unwrap_or(0);
            let listener = tokio::net::TcpListener::bind((args.callback_host.as_str(), port))
                .await
                .map_err(|e| {
                    AppError::network(
                        "callback_bind",
                        format!("Failed to bind OAuth callback listener: {e}"),
                        false,
                        Some("Try a different `--callback-port`.".into()),
                    )
                })?;
            let bound_port = listener
                .local_addr()
                .map_err(|e| AppError::server(format!("local_addr failed: {e}"), None))?
                .port();
            let redirect_uri = format!("http://{}:{bound_port}/callback", args.callback_host);

            let mut req =
                AuthorizationRequest::new(&redirect_uri).with_client_name(&args.client_name);
            if !scopes.is_empty() {
                req = req.with_scopes(scopes.clone());
            } else {
                req = req.with_initial_scope_selection();
            }
            if let Some(cid) = &args.client_id {
                req = req.with_preregistered_client(cid);
            }
            if let Some(sec) = &client_secret {
                req = req.with_client_secret(sec.expose());
            }
            if let Some(cimd) = &args.client_metadata_url {
                req = req.with_client_metadata_url(cimd);
            }

            let session = AuthorizationSession::new(manager, req)
                .await
                .map_err(|(_, e)| {
                    let secrets: Vec<&str> = client_secret
                        .as_ref()
                        .map(|s| vec![s.expose()])
                        .unwrap_or_default();
                    let safe = redact_text(&format!("{e}"), &secrets);
                    AppError::auth(
                        format!("Failed to start OAuth authorization session: {safe}"),
                        None,
                    )
                })?;
            let auth_url = session.get_authorization_url().to_string();
            let allow_loopback_http = Url::parse(&server_url)
                .ok()
                .and_then(|u| u.host_str().map(is_loopback_host))
                .unwrap_or(false);
            validate_authorization_url(&auth_url, allow_loopback_http)?;
            eprintln!("Open the following URL to authorize tea-mcp:\n  {auth_url}");
            let _ = open::that(&auth_url);

            let (tx, rx) = oneshot::channel();
            let state: CallbackSender = Arc::new(Mutex::new(Some(tx)));
            let router = Router::new()
                .route("/callback", get(oauth_callback_handler))
                .with_state(state);
            let server_handle = tokio::spawn(async move {
                let _ = axum::serve(listener, router).await;
            });

            let cb = tokio::select! {
                res = rx => res.map_err(|_| AppError::cancelled("OAuth callback channel closed."))?,
                _ = tokio::signal::ctrl_c() => {
                    server_handle.abort();
                    return Err(AppError::cancelled("OAuth login cancelled by user."));
                }
            };
            server_handle.abort();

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
                    let secrets: Vec<&str> = client_secret
                        .as_ref()
                        .map(|s| vec![s.expose()])
                        .unwrap_or_default();
                    let safe = redact_text(&format!("{e}"), &secrets);
                    AppError::auth(format!("OAuth callback exchange failed: {safe}"), None)
                })?;
            let exp = extract_expires_at(&token);
            (discovered_issuer, exp, "authorization-code".to_string())
        }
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

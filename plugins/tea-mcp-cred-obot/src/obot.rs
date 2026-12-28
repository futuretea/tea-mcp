use std::process::Stdio;
use std::time::{Duration, Instant};

use chrono::{DateTime, Datelike, Utc};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::net::{
    build_http_client, derive_app_url, is_loopback_host, read_bounded_bytes, validate_remote_url,
};
use crate::protocol::{
    CredentialRequestSpec, CredentialResponse, ResourceKind, emit_device_code_progress,
    emit_status_progress,
};
use crate::scopes::{ObotApiKeyScopes, derive_scopes, scopes_satisfy};

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ObotPluginConfig {
    #[serde(default)]
    app_url: Option<String>,
    #[serde(default)]
    auth_provider: Option<String>,
    #[serde(default)]
    token_env: Option<String>,
    #[serde(default)]
    token_name: Option<String>,
    #[serde(default)]
    token_description: Option<String>,
    #[serde(default)]
    no_expiration: bool,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    poll_interval_ms: Option<u64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateTokenRequest {
    #[serde(skip_serializing_if = "String::is_empty")]
    name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    description: String,
    provider_name: String,
    provider_namespace: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    no_expiration: bool,
    scopes: ObotApiKeyScopes,
}

#[derive(Debug, Deserialize)]
struct CreateTokenResponse {
    id: String,
    #[serde(rename = "token-path")]
    token_path: String,
    #[serde(rename = "device-code")]
    device_code: String,
}

#[derive(Debug, Deserialize)]
struct PollTokenResponse {
    #[serde(default, alias = "Token")]
    token: String,
    #[serde(default, alias = "Error")]
    error: String,
    #[serde(default, rename = "expiresAt", alias = "ExpiresAt")]
    expires_at: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AuthProviderList {
    #[serde(default)]
    items: Vec<AuthProviderItem>,
}

#[derive(Debug, Clone, Deserialize)]
struct AuthProviderItem {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    namespace: String,
    #[serde(default)]
    configured: bool,
}

#[derive(Debug, Deserialize)]
struct UserMeResponse {
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    username: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApiKeyAuthResponse {
    #[serde(default)]
    allowed: bool,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    scopes: ObotApiKeyScopes,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    preferred_username: Option<String>,
}

enum ScopeValidationOutcome {
    Validated(Option<String>),
    EndpointUnavailable,
}

enum EnvTokenError {
    NeedsLogin(String),
    Fatal(String),
}

fn parse_config(raw: &serde_json::Value) -> Result<ObotPluginConfig, String> {
    if raw.is_null() {
        return Ok(ObotPluginConfig::default());
    }
    serde_json::from_value(raw.clone()).map_err(|e| format!("Invalid obot plugin config: {e}"))
}

fn select_auth_provider(
    items: Vec<AuthProviderItem>,
    preferred: Option<&str>,
) -> Result<AuthProviderItem, String> {
    let configured: Vec<AuthProviderItem> = items.into_iter().filter(|p| p.configured).collect();
    if configured.is_empty() {
        return Err("No configured auth providers found on the Obot server.".to_string());
    }
    if let Some(pref) = preferred.map(str::trim).filter(|s| !s.is_empty()) {
        return configured
            .into_iter()
            .find(|p| {
                p.id.eq_ignore_ascii_case(pref)
                    || p.name.eq_ignore_ascii_case(pref)
                    || format!("{}/{}", p.namespace, p.id).eq_ignore_ascii_case(pref)
            })
            .ok_or_else(|| format!("Configured Obot auth provider `{pref}` not found."));
    }
    if configured.len() == 1 {
        return Ok(configured.into_iter().next().unwrap());
    }
    let names: Vec<String> = configured
        .iter()
        .map(|p| format!("{} ({}/{})", p.name, p.namespace, p.id))
        .collect();
    Err(format!(
        "Multiple configured Obot auth providers found ({}). Set `authProvider` in provider `--config-json`.",
        names.join(", ")
    ))
}

fn parse_optional_expires_at(raw: Option<&str>) -> Option<DateTime<Utc>> {
    let text = raw?.trim();
    if text.is_empty() {
        return None;
    }
    let parsed = DateTime::parse_from_rfc3339(text).ok()?.with_timezone(&Utc);
    if parsed.year() <= 1 {
        None
    } else {
        Some(parsed)
    }
}

fn open_browser_quietly(url: &str) {
    for mut cmd in open::commands(url) {
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if cmd.spawn().is_ok() {
            return;
        }
    }
}

async fn verify_token_me(
    client: &reqwest::Client,
    api_base: &str,
    token: &str,
) -> Result<Option<String>, String> {
    let resp = client
        .get(format!("{api_base}/me"))
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| format!("Failed verifying token against Obot `/api/me`: {e}"))?;
    if resp.status() == reqwest::StatusCode::UNAUTHORIZED
        || resp.status() == reqwest::StatusCode::FORBIDDEN
    {
        return Err("unauthorized".to_string());
    }
    if !resp.status().is_success() {
        return Err(format!("Obot `/api/me` returned HTTP {}", resp.status()));
    }
    let body = read_bounded_bytes(resp).await?;
    let user: UserMeResponse = serde_json::from_slice(&body)
        .map_err(|_| "Obot `/api/me` did not return a valid JSON user object.".to_string())?;
    Ok(user
        .email
        .filter(|s| !s.trim().is_empty())
        .or_else(|| user.username.filter(|s| !s.trim().is_empty())))
}

async fn fetch_auth_provider(
    client: &reqwest::Client,
    api_base: &str,
    preferred: Option<&str>,
) -> Result<AuthProviderItem, String> {
    let resp = client
        .get(format!("{api_base}/auth-providers"))
        .send()
        .await
        .map_err(|e| format!("Failed querying Obot `/api/auth-providers`: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "Obot `/api/auth-providers` returned HTTP {}.",
            resp.status()
        ));
    }
    let body = read_bounded_bytes(resp).await?;
    let list: AuthProviderList = serde_json::from_slice(&body)
        .map_err(|e| format!("Invalid `/api/auth-providers` response: {e}"))?;
    select_auth_provider(list.items, preferred)
}

async fn create_token_request(
    client: &reqwest::Client,
    api_base: &str,
    payload: &CreateTokenRequest,
) -> Result<CreateTokenResponse, String> {
    let resp = client
        .post(format!("{api_base}/token-request"))
        .json(payload)
        .send()
        .await
        .map_err(|e| format!("Failed creating Obot token request: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "Obot `/api/token-request` failed with HTTP {}.",
            resp.status()
        ));
    }
    let body = read_bounded_bytes(resp).await?;
    let created: CreateTokenResponse = serde_json::from_slice(&body)
        .map_err(|e| format!("Invalid `/api/token-request` response: {e}"))?;
    if created.id.trim().is_empty()
        || created.token_path.trim().is_empty()
        || created.device_code.trim().is_empty()
    {
        return Err(
            "Obot `/api/token-request` response missed id, token-path, or device-code.".into(),
        );
    }
    let id = created.id.trim().to_string();
    if id == "."
        || id.contains("..")
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(
            "Obot `/api/token-request` returned an invalid token request identifier.".into(),
        );
    }
    let mut created = created;
    created.id = id;
    Ok(created)
}

async fn poll_token_request(
    client: &reqwest::Client,
    api_base: &str,
    request_id: &str,
    timeout: Duration,
    poll_interval: Duration,
) -> Result<(String, Option<DateTime<Utc>>), String> {
    let deadline = Instant::now() + timeout;
    let poll_url = format!("{api_base}/token-request/{request_id}");
    loop {
        let resp = client
            .get(&poll_url)
            .send()
            .await
            .map_err(|e| format!("Failed polling Obot token request: {e}"))?;
        if resp.status().is_success() {
            let body = read_bounded_bytes(resp).await?;
            let polled: PollTokenResponse = serde_json::from_slice(&body)
                .map_err(|e| format!("Invalid token poll response: {e}"))?;
            if !polled.error.trim().is_empty() {
                return Err(format!(
                    "Obot device authorization failed: {}",
                    polled.error.trim()
                ));
            }
            if !polled.token.trim().is_empty() {
                return Ok((
                    polled.token,
                    parse_optional_expires_at(polled.expires_at.as_deref()),
                ));
            }
        } else if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err("Obot token request expired or was not found.".to_string());
        }

        if Instant::now() >= deadline {
            return Err("Timed out waiting for Obot device-code approval.".to_string());
        }
        tokio::select! {
            _ = tokio::time::sleep(poll_interval) => {}
            _ = tokio::signal::ctrl_c() => {
                return Err("Device-code login cancelled.".to_string());
            }
        }
    }
}

async fn initiate_device_code(
    client: &reqwest::Client,
    app_url: &Url,
    api_base: &str,
    cfg: &ObotPluginConfig,
    spec: &CredentialRequestSpec,
    api_scopes: ObotApiKeyScopes,
) -> Result<(CreateTokenResponse, String, String), String> {
    let provider = fetch_auth_provider(client, api_base, cfg.auth_provider.as_deref()).await?;
    let default_desc = match spec.resource_kind {
        ResourceKind::Registry => "tea-mcp registry discovery".to_string(),
        ResourceKind::McpServer => format!("tea-mcp server ({})", spec.profile),
    };
    let created = create_token_request(
        client,
        api_base,
        &CreateTokenRequest {
            name: cfg
                .token_name
                .clone()
                .unwrap_or_else(|| "tea-mcp".to_string()),
            description: cfg.token_description.clone().unwrap_or(default_desc),
            provider_name: provider.id.clone(),
            provider_namespace: provider.namespace.clone(),
            no_expiration: cfg.no_expiration,
            scopes: api_scopes,
        },
    )
    .await?;

    let allow_loopback = app_url.host_str().is_some_and(is_loopback_host);
    let resolved_token_path = if created.token_path.starts_with('/') {
        app_url
            .join(&created.token_path)
            .map(|u| u.to_string())
            .unwrap_or_else(|_| created.token_path.clone())
    } else {
        created.token_path.clone()
    };
    let verified_uri = validate_remote_url(&resolved_token_path, allow_loopback)
        .map(|u| u.to_string())
        .map_err(|msg| format!("Unsafe Obot verification URL: {msg}"))?;
    let provider_label = if provider.name.trim().is_empty() {
        provider.id
    } else {
        provider.name
    };
    Ok((created, verified_uri, provider_label))
}

async fn run_login(spec: &CredentialRequestSpec) -> Result<CredentialResponse, String> {
    if !spec.interactive {
        return Ok(CredentialResponse::needs_login(
            "Obot device-code login requires interactive mode.",
            None,
        ));
    }
    let cfg = parse_config(&spec.config)?;
    let app_url = derive_app_url(cfg.app_url.as_deref(), &spec.resource_url, &spec.origin)?;
    let effective_scopes = if !spec.scopes.is_empty() {
        &spec.scopes
    } else {
        &cfg.scopes
    };
    let (api_scopes, scope_labels) =
        derive_scopes(spec.resource_kind, &spec.resource_url, effective_scopes)?;
    let api_base = format!("{}/api", app_url.as_str().trim_end_matches('/'));
    let client = build_http_client(&app_url, Duration::from_secs(30), spec.insecure)?;
    let (created, verified_uri, provider_label) =
        initiate_device_code(&client, &app_url, &api_base, &cfg, spec, api_scopes).await?;

    emit_device_code_progress(
        spec.progress_jsonl,
        &verified_uri,
        created.device_code.trim(),
        300,
        &provider_label,
    );
    if !spec.no_open {
        open_browser_quietly(&verified_uri);
    }
    emit_status_progress(spec.progress_jsonl, "Waiting for browser approval...");

    let poll_interval = Duration::from_millis(cfg.poll_interval_ms.unwrap_or(500).clamp(50, 5000));
    let login_timeout = Duration::from_secs(spec.timeout_secs.clamp(5, 900));
    let (token, expires_at) = poll_token_request(
        &client,
        &api_base,
        &created.id,
        login_timeout,
        poll_interval,
    )
    .await?;
    let account = verify_token_me(&client, &api_base, &token)
        .await
        .ok()
        .flatten();
    Ok(CredentialResponse::authenticated(
        token,
        expires_at,
        true,
        scope_labels,
        account,
    ))
}

pub async fn handle_login(spec: &CredentialRequestSpec) -> CredentialResponse {
    match run_login(spec).await {
        Ok(resp) => resp,
        Err(msg) => CredentialResponse::error(msg, None),
    }
}

async fn verify_token_scopes(
    client: &reqwest::Client,
    api_base: &str,
    token: &str,
    required: &ObotApiKeyScopes,
) -> Result<ScopeValidationOutcome, EnvTokenError> {
    let resp = client
        .post(format!("{api_base}/api-keys/auth"))
        .bearer_auth(token)
        .json(&serde_json::json!({ "validateOnly": true }))
        .send()
        .await
        .map_err(|e| EnvTokenError::Fatal(format!("Failed validating Obot API key scopes: {e}")))?;
    if matches!(
        resp.status(),
        reqwest::StatusCode::NOT_FOUND | reqwest::StatusCode::METHOD_NOT_ALLOWED
    ) {
        return Ok(ScopeValidationOutcome::EndpointUnavailable);
    }
    if matches!(
        resp.status(),
        reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN
    ) {
        return Err(EnvTokenError::NeedsLogin(
            "Obot API key was rejected (401/403).".to_string(),
        ));
    }
    if !resp.status().is_success() {
        return Err(EnvTokenError::Fatal(format!(
            "Obot `/api/api-keys/auth` returned HTTP {}.",
            resp.status()
        )));
    }
    let body = read_bounded_bytes(resp)
        .await
        .map_err(EnvTokenError::Fatal)?;
    let auth: ApiKeyAuthResponse = serde_json::from_slice(&body).map_err(|_| {
        EnvTokenError::Fatal("Obot `/api/api-keys/auth` returned invalid JSON.".to_string())
    })?;
    if !auth.allowed {
        let reason = auth.reason.trim();
        let msg = if reason.is_empty() {
            "Obot API key was not allowed.".to_string()
        } else {
            format!("Obot API key was not allowed: {reason}")
        };
        return Err(EnvTokenError::NeedsLogin(msg));
    }
    scopes_satisfy(&auth.scopes, required).map_err(EnvTokenError::NeedsLogin)?;
    let account = auth
        .email
        .filter(|s| !s.trim().is_empty())
        .or_else(|| auth.preferred_username.filter(|s| !s.trim().is_empty()));
    Ok(ScopeValidationOutcome::Validated(account))
}

async fn resolve_env_token(
    spec: &CredentialRequestSpec,
    cfg: &ObotPluginConfig,
    env_name: &str,
    token: &str,
) -> CredentialResponse {
    let app_url = match derive_app_url(cfg.app_url.as_deref(), &spec.resource_url, &spec.origin) {
        Ok(u) => u,
        Err(msg) => return CredentialResponse::error(msg, None),
    };
    let effective_scopes = if !spec.scopes.is_empty() {
        &spec.scopes
    } else {
        &cfg.scopes
    };
    let (required_scopes, scope_labels) =
        match derive_scopes(spec.resource_kind, &spec.resource_url, effective_scopes) {
            Ok(pair) => pair,
            Err(msg) => return CredentialResponse::error(msg, None),
        };
    let api_base = format!("{}/api", app_url.as_str().trim_end_matches('/'));
    let client = match build_http_client(
        &app_url,
        Duration::from_secs(spec.timeout_secs.clamp(2, 60)),
        spec.insecure,
    ) {
        Ok(c) => c,
        Err(msg) => return CredentialResponse::error(msg, None),
    };
    match verify_token_scopes(&client, &api_base, token, &required_scopes).await {
        Ok(ScopeValidationOutcome::Validated(account)) => {
            CredentialResponse::authenticated(token.to_string(), None, false, scope_labels, account)
        }
        Ok(ScopeValidationOutcome::EndpointUnavailable) => {
            match verify_token_me(&client, &api_base, token).await {
                Ok(me_account) => CredentialResponse::authenticated(
                    token.to_string(),
                    None,
                    false,
                    scope_labels,
                    me_account,
                ),
                Err(err) if err == "unauthorized" => CredentialResponse::needs_login(
                    format!("Obot token in `{env_name}` was rejected (401/403)."),
                    None,
                ),
                Err(err) => CredentialResponse::error(err, None),
            }
        }
        Err(EnvTokenError::NeedsLogin(reason)) => CredentialResponse::needs_login(
            format!("Obot token in `{env_name}` cannot access this target: {reason}"),
            None,
        ),
        Err(EnvTokenError::Fatal(msg)) => CredentialResponse::error(msg, None),
    }
}

pub async fn handle_get_or_status(spec: &CredentialRequestSpec) -> CredentialResponse {
    let cfg = match parse_config(&spec.config) {
        Ok(c) => c,
        Err(msg) => return CredentialResponse::error(msg, None),
    };
    if let Some(env_name) = cfg
        .token_env
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && let Ok(token) = std::env::var(env_name)
        && !token.trim().is_empty()
    {
        return resolve_env_token(spec, &cfg, env_name, token.trim()).await;
    }

    let reason = match spec.previous_error.as_deref() {
        Some("expired") => "Cached Obot token expired; interactive device-code login is required.",
        Some("unauthorized") => {
            "Obot server rejected the previous token (401); interactive device-code login is required."
        }
        _ => "No active Obot session; interactive device-code login is required.",
    };
    CredentialResponse::needs_login(format!("{reason} Target: `{}`.", spec.resource_url), None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn treats_go_zero_timestamp_as_none() {
        assert!(parse_optional_expires_at(Some("0001-01-01T00:00:00Z")).is_none());
        assert!(parse_optional_expires_at(Some("2030-06-01T00:00:00Z")).is_some());
    }
}

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use http::StatusCode;
use reqwest::header::{ACCEPT, AUTHORIZATION, USER_AGENT, WWW_AUTHENTICATE};
use serde::de::DeserializeOwned;
use url::Url;

use crate::auth::{
    ResolvedRuntimeAuth, build_runtime_auth, is_local_credential_store_error,
    resolve_profile_target,
};
use crate::cli::args::CredentialStoreChoice;
use crate::error::{AppError, ExitStatus, RedactedSecret, redact_text};
use crate::paths::AppPaths;
use crate::storage::credentials::{CredentialBackend, build_credential_backend};
use crate::storage::registries::registry_servers_url;
use crate::storage::sessions::SessionStore;

use super::net::{build_registry_http_client, validate_registry_url_host};
use super::types::{RegistryServerEntry, RegistryServerList};

pub const MAX_REGISTRY_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_ALL_PAGES: usize = 20;
const MAX_ALL_PAGES_ITEMS: usize = 1000;
const MAX_ERROR_BODY_PREVIEW: usize = 512;

#[derive(Debug, Clone)]
pub struct RegistryClientConfig {
    pub base_url: String,
    pub profile: Option<String>,
    pub explicit_profile: bool,
    pub no_profile: bool,
    pub insecure: bool,
    pub timeout: Duration,
}

#[derive(Debug, Clone)]
pub struct RegistryListOutcome {
    pub servers: Vec<RegistryServerEntry>,
    pub next_cursor: Option<String>,
}

pub struct RegistryClient {
    cfg: RegistryClientConfig,
    paths: AppPaths,
    store_choice: CredentialStoreChoice,
    http: reqwest::Client,
}

impl RegistryClient {
    pub fn new(
        cfg: RegistryClientConfig,
        paths: AppPaths,
        store_choice: CredentialStoreChoice,
    ) -> Result<Self, AppError> {
        let http = build_registry_http_client(cfg.timeout, cfg.insecure)?;
        Ok(Self {
            cfg,
            paths,
            store_choice,
            http,
        })
    }

    pub async fn list_servers(
        &self,
        query: Option<&str>,
        limit: usize,
        cursor: Option<&str>,
        all_pages: bool,
    ) -> Result<RegistryListOutcome, AppError> {
        let auth = self.resolve_runtime_auth().await?;
        let mut collected = Vec::new();
        let mut current_cursor = cursor
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .map(ToString::to_string);
        let mut seen_cursors = HashSet::new();
        if let Some(initial) = &current_cursor {
            seen_cursors.insert(initial.clone());
        }
        let mut pages_fetched = 0usize;

        loop {
            let url = build_list_url(&self.cfg.base_url, query, limit, current_cursor.as_deref())?;
            let page: RegistryServerList = self.send_get_json(url, auth.as_ref()).await?;
            pages_fetched += 1;
            collected.extend(page.servers);

            let next = page
                .metadata
                .and_then(|m| m.next_cursor)
                .filter(|c| !c.trim().is_empty());

            if !all_pages {
                return Ok(RegistryListOutcome {
                    servers: collected,
                    next_cursor: next,
                });
            }

            let Some(next_cursor) = next else {
                return Ok(RegistryListOutcome {
                    servers: collected,
                    next_cursor: None,
                });
            };
            if !seen_cursors.insert(next_cursor.clone()) {
                return Ok(RegistryListOutcome {
                    servers: collected,
                    next_cursor: None,
                });
            }
            if pages_fetched >= MAX_ALL_PAGES || collected.len() >= MAX_ALL_PAGES_ITEMS {
                return Ok(RegistryListOutcome {
                    servers: collected,
                    next_cursor: Some(next_cursor),
                });
            }
            current_cursor = Some(next_cursor);
        }
    }

    pub async fn get_server(&self, server_name: &str) -> Result<RegistryServerEntry, AppError> {
        let trimmed = server_name.trim();
        if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
            return Err(AppError::usage(
                format!("Invalid registry server name `{server_name}`."),
                Some("Provide a valid server name from `tea-mcp registry search`.".into()),
            ));
        }
        let encoded = percent_encode_path_segment(trimmed);
        let raw = format!(
            "{}/v0.1/servers/{encoded}/versions/latest",
            self.cfg.base_url.trim_end_matches('/')
        );
        let url = Url::parse(&raw).map_err(|e| {
            AppError::usage(
                format!("Invalid registry server name `{trimmed}`: {e}"),
                None,
            )
        })?;
        let auth = self.resolve_runtime_auth().await?;
        self.send_get_json(url, auth.as_ref()).await
    }

    async fn resolve_runtime_auth(&self) -> Result<Option<ResolvedRuntimeAuth>, AppError> {
        if self.cfg.no_profile {
            return Ok(None);
        }
        let profile_name = self.cfg.profile.as_deref().unwrap_or("default");
        let servers_url = registry_servers_url(&self.cfg.base_url);
        let profiles = SessionStore::new(self.paths.clone()).load_profiles()?;
        let matched = resolve_profile_target(&servers_url, profile_name, &profiles)?;
        if matched.is_none() {
            if self.cfg.explicit_profile {
                return Err(needs_auth_error(
                    &self.cfg.base_url,
                    Some(profile_name),
                    None,
                ));
            }
            return Ok(None);
        }

        let backend: Arc<dyn CredentialBackend> = Arc::from(build_credential_backend(
            self.paths.clone(),
            &self.store_choice,
        ));
        let resolved = build_runtime_auth(
            &servers_url,
            profile_name,
            &self.paths,
            backend,
            self.cfg.insecure,
            None,
        )
        .await?;
        if resolved.is_none() && self.cfg.explicit_profile {
            return Err(needs_auth_error(
                &self.cfg.base_url,
                Some(profile_name),
                None,
            ));
        }
        Ok(resolved)
    }

    async fn resolve_request_token(
        &self,
        auth: Option<&ResolvedRuntimeAuth>,
    ) -> Result<Option<RedactedSecret>, AppError> {
        let profile_name = self.cfg.profile.as_deref().unwrap_or("default");
        match auth {
            None => Ok(None),
            Some(ResolvedRuntimeAuth::Bearer(tok)) => Ok(Some(tok.clone())),
            Some(ResolvedRuntimeAuth::OAuth(mgr)) => match mgr.get_access_token().await {
                Ok(tok) => Ok(Some(RedactedSecret::new(tok))),
                Err(err) => {
                    let safe = redact_text(&err.to_string(), &[]);
                    if is_local_credential_store_error(&safe.to_ascii_lowercase()) {
                        Err(AppError::auth(
                            format!("Failed to load registry OAuth token: {safe}"),
                            None,
                        ))
                    } else {
                        Err(needs_auth_error(
                            &self.cfg.base_url,
                            Some(profile_name),
                            None,
                        ))
                    }
                }
            },
        }
    }

    async fn send_get_json<T: DeserializeOwned>(
        &self,
        url: Url,
        auth: Option<&ResolvedRuntimeAuth>,
    ) -> Result<T, AppError> {
        validate_registry_url_host(&url)?;
        let token = self.resolve_request_token(auth).await?;
        let secrets: Vec<&str> = token.as_ref().map(|t| vec![t.expose()]).unwrap_or_default();

        let mut req = self
            .http
            .get(url.clone())
            .header(ACCEPT, "application/json")
            .header(USER_AGENT, format!("tea-mcp/{}", env!("CARGO_PKG_VERSION")));
        if let Some(tok) = &token {
            req = req.header(AUTHORIZATION, format!("Bearer {}", tok.expose()));
        }

        let mut resp = req.send().await.map_err(|e| {
            let safe = redact_text(&e.to_string(), &secrets);
            let category = if e.is_timeout() {
                "timeout"
            } else {
                "transport"
            };
            AppError::network(
                category,
                format!(
                    "Registry request to `{}` failed: {safe}",
                    url.origin().ascii_serialization()
                ),
                false,
                Some("Check registry URL, connectivity, or increase `--timeout`.".into()),
            )
        })?;

        let status = resp.status();
        let www_auth = resp
            .headers()
            .get(WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let body = read_bounded_body(&mut resp, MAX_REGISTRY_RESPONSE_BYTES, &secrets).await?;

        if !status.is_success() {
            return Err(map_registry_http_error(
                status,
                &body,
                &secrets,
                &self.cfg.base_url,
                self.cfg.profile.as_deref(),
                www_auth.as_deref(),
            ));
        }

        serde_json::from_slice(&body).map_err(|e| {
            AppError::server(
                format!("Invalid JSON response from MCP Registry: {e}"),
                Some("Verify the URL points to a standard MCP Registry v0.1 endpoint.".into()),
            )
        })
    }
}

fn build_list_url(
    base_url: &str,
    query: Option<&str>,
    limit: usize,
    cursor: Option<&str>,
) -> Result<Url, AppError> {
    let mut url = Url::parse(&registry_servers_url(base_url)).map_err(|e| {
        AppError::usage(format!("Invalid registry base URL `{base_url}`: {e}"), None)
    })?;
    {
        let mut pairs = url.query_pairs_mut();
        if let Some(q) = query.map(str::trim).filter(|q| !q.is_empty()) {
            pairs.append_pair("search", q);
        }
        if limit > 0 {
            pairs.append_pair("limit", &limit.to_string());
        }
        if let Some(c) = cursor.map(str::trim).filter(|c| !c.is_empty()) {
            pairs.append_pair("cursor", c);
        }
    }
    Ok(url)
}

pub fn percent_encode_path_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.as_bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'.' | b'_' | b'~');
        if unreserved {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

async fn read_bounded_body(
    resp: &mut reqwest::Response,
    max_bytes: usize,
    secrets: &[&str],
) -> Result<Vec<u8>, AppError> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(AppError::server(
            format!("Registry response exceeds maximum size of {max_bytes} bytes."),
            Some("Narrow your query or reduce `--limit`.".into()),
        ));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        let safe = redact_text(&e.to_string(), secrets);
        AppError::network(
            "transport",
            format!("Failed to read registry response body: {safe}"),
            false,
            None,
        )
    })? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(AppError::server(
                format!("Registry response exceeds maximum size of {max_bytes} bytes."),
                Some("Narrow your query or reduce `--limit`.".into()),
            ));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

pub fn needs_auth_error(
    base_url: &str,
    profile: Option<&str>,
    _www_authenticate: Option<&str>,
) -> AppError {
    let servers_url = registry_servers_url(base_url);
    let bearer_target = Url::parse(base_url)
        .map(|u| u.origin().ascii_serialization())
        .unwrap_or_else(|_| servers_url.clone());
    let profile_flag = match profile {
        Some(p) if p != "default" => format!(" --profile {p}"),
        _ => String::new(),
    };
    AppError {
        exit: ExitStatus::Auth,
        category: "needs_auth".into(),
        message: format!("MCP Registry `{servers_url}` requires authentication."),
        retryable: false,
        hint: Some(format!(
            "Run `tea-mcp auth login {servers_url}{profile_flag}` (OAuth 2.1) or `printf '%s' \"$TOKEN\" | tea-mcp auth login {bearer_target}{profile_flag} --token-stdin --grant bearer` (API key)."
        )),
    }
}

fn map_registry_http_error(
    status: StatusCode,
    body: &[u8],
    secrets: &[&str],
    base_url: &str,
    profile: Option<&str>,
    www_authenticate: Option<&str>,
) -> AppError {
    match status {
        StatusCode::UNAUTHORIZED => needs_auth_error(base_url, profile, www_authenticate),
        StatusCode::FORBIDDEN => AppError::auth(
            format!(
                "Authenticated principal is not authorized to access registry `{base_url}` (HTTP 403)."
            ),
            Some("Check your account permissions or API key scopes on the registry server.".into()),
        ),
        StatusCode::NOT_FOUND => AppError::not_found(
            "Registry server or endpoint not found (HTTP 404).",
            Some(
                "Check the server name with `tea-mcp registry search` or verify the registry URL."
                    .into(),
            ),
        ),
        other => {
            let preview = String::from_utf8_lossy(&body[..body.len().min(MAX_ERROR_BODY_PREVIEW)]);
            let safe = redact_text(preview.trim(), secrets);
            let msg = if safe.is_empty() {
                format!("Registry returned HTTP {other}.")
            } else {
                format!("Registry returned HTTP {other}: {safe}")
            };
            AppError::server(msg, None)
        }
    }
}

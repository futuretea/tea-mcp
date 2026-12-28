use crate::error::AppError;
use crate::registry::net::validate_discovered_remote_url_static;
use crate::storage::registries::derive_registry_session_name;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

/// Wire response from `GET /v0.1/servers` per the MCP Registry API v0.1 specification.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RegistryServerList {
    #[serde(default)]
    pub servers: Vec<RegistryServerEntry>,
    #[serde(default)]
    pub metadata: Option<RegistryListMetadata>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryListMetadata {
    #[serde(default)]
    pub next_cursor: Option<String>,
    #[serde(default)]
    pub count: Option<usize>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RegistryServerEntry {
    pub server: RegistryServerDetail,
    #[serde(default, rename = "_meta")]
    pub meta: Option<Value>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryServerDetail {
    pub name: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub website_url: Option<String>,
    #[serde(default)]
    pub icons: Vec<Value>,
    #[serde(default)]
    pub remotes: Vec<RegistryRemote>,
    #[serde(default)]
    pub packages: Vec<Value>,
    #[serde(default)]
    pub repository: Option<Value>,
    #[serde(default, rename = "_meta")]
    pub meta: Option<Value>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryRemote {
    #[serde(rename = "type")]
    pub transport_type: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<Vec<Value>>,
}

/// Concise item emitted by `tea-mcp registry search --json`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrySearchItem {
    pub registry: String,
    pub name: String,
    pub title: String,
    pub description: String,
    pub version: String,
    pub transport: Option<String>,
    pub connect_url: Option<String>,
    pub connect_ref: Option<String>,
    pub suggested_name: String,
    pub configuration_required: bool,
}

/// Detailed view emitted by `tea-mcp registry show --json`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryServerShow {
    pub registry: String,
    pub name: String,
    pub title: String,
    pub description: String,
    pub readme: Option<String>,
    pub version: String,
    pub transport: Option<String>,
    pub connect_url: Option<String>,
    pub connect_ref: Option<String>,
    pub suggested_name: String,
    pub configuration_required: bool,
    pub configuration_message: Option<String>,
    pub remotes: Vec<RegistryRemote>,
    pub packages: Vec<Value>,
    pub website_url: Option<String>,
    pub repository: Option<Value>,
    #[serde(rename = "_meta")]
    pub meta: Option<Value>,
}

/// Partial failure descriptor when searching across multiple registries.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrySearchError {
    pub registry: String,
    pub code: u8,
    pub category: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

/// Select the preferred Streamable HTTP remote URL from a registry server detail.
pub fn select_connectable_remote(
    detail: &RegistryServerDetail,
) -> Result<(String, String), AppError> {
    if let Some(remote) = detail
        .remotes
        .iter()
        .find(|r| r.transport_type.eq_ignore_ascii_case("streamable-http"))
    {
        let validated = validate_remote_url(&remote.url)?;
        return Ok(("streamable-http".to_string(), validated));
    }
    if !detail.remotes.is_empty() {
        let types: Vec<&str> = detail
            .remotes
            .iter()
            .map(|r| r.transport_type.as_str())
            .collect();
        return Err(AppError::usage(
            format!(
                "Registry server `{}` does not advertise a `streamable-http` remote (found: {}).",
                detail.name,
                types.join(", ")
            ),
            Some("Inspect the server with `tea-mcp registry show` for connection details.".into()),
        ));
    }
    if !detail.packages.is_empty() {
        return Err(AppError::usage(
            format!(
                "Registry server `{}` publishes local packages rather than a remote HTTP endpoint.",
                detail.name
            ),
            Some("Inspect package details with `tea-mcp registry show` and connect via stdio config if trusted.".into()),
        ));
    }
    Err(AppError::usage(
        format!(
            "Registry server `{}` has no connectable remote URL.",
            detail.name
        ),
        Some("Inspect the entry with `tea-mcp registry show`.".into()),
    ))
}

fn validate_remote_url(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed).map_err(|e| {
        AppError::server(
            format!("Registry returned malformed remote URL `{trimmed}`: {e}"),
            None,
        )
    })?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(AppError::server(
            format!(
                "Registry returned unsupported remote URL scheme `{}`.",
                parsed.scheme()
            ),
            Some("Only `http://` and `https://` Streamable HTTP remotes are supported.".into()),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AppError::server(
            "Registry returned remote URL containing embedded credentials.",
            None,
        ));
    }
    Ok(parsed.to_string().trim_end_matches('/').to_string())
}

pub fn extract_readme(detail: &RegistryServerDetail) -> Option<String> {
    detail
        .meta
        .as_ref()?
        .get("io.modelcontextprotocol.registry/publisher-provided")?
        .get("github")?
        .get("readme")?
        .as_str()
        .map(ToString::to_string)
}

pub fn extract_configuration_meta(entry_meta: Option<&Value>) -> (bool, Option<String>) {
    let Some(obot_meta) = entry_meta.and_then(|m| m.get("ai.obot/server")) else {
        return (false, None);
    };
    let required = obot_meta
        .get("configurationRequired")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let message = obot_meta
        .get("configurationMessage")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    (required, message)
}

fn primary_remote_preview(
    registry_base_url: &str,
    detail: &RegistryServerDetail,
) -> (Option<String>, Option<String>) {
    if let Ok((transport, url)) = select_connectable_remote(detail) {
        let validated = validate_discovered_remote_url_static(registry_base_url, &url)
            .ok()
            .map(|_| url);
        return (Some(transport), validated);
    }
    if let Some(first) = detail.remotes.first() {
        // Non-connectable transports (e.g. legacy `sse`) keep their transport label for
        // diagnostics while emitting `connectUrl: null` so hosts never treat them as connectable.
        return (Some(first.transport_type.clone()), None);
    }
    (None, None)
}

pub fn to_search_item(
    registry_label: &str,
    registry_base_url: &str,
    is_named_alias: bool,
    entry: &RegistryServerEntry,
) -> RegistrySearchItem {
    let detail = &entry.server;
    let title = detail
        .title
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .unwrap_or(&detail.name)
        .to_string();
    let (transport, connect_url) = primary_remote_preview(registry_base_url, detail);
    let connect_ref = is_named_alias.then(|| format!("registry:{registry_label}/{}", detail.name));
    let (configuration_required, _) = extract_configuration_meta(entry.meta.as_ref());
    let suggested_name = derive_registry_session_name(detail.title.as_deref(), &detail.name);

    RegistrySearchItem {
        registry: registry_label.to_string(),
        name: detail.name.clone(),
        title,
        description: detail.description.clone(),
        version: detail.version.clone(),
        transport,
        connect_url,
        connect_ref,
        suggested_name,
        configuration_required,
    }
}

pub fn to_server_show(
    registry_label: &str,
    registry_base_url: &str,
    is_named_alias: bool,
    entry: &RegistryServerEntry,
) -> RegistryServerShow {
    let item = to_search_item(registry_label, registry_base_url, is_named_alias, entry);
    let detail = &entry.server;
    let (configuration_required, configuration_message) =
        extract_configuration_meta(entry.meta.as_ref());

    RegistryServerShow {
        registry: item.registry,
        name: item.name,
        title: item.title,
        description: item.description,
        readme: extract_readme(detail),
        version: item.version,
        transport: item.transport,
        connect_url: item.connect_url,
        connect_ref: item.connect_ref,
        suggested_name: item.suggested_name,
        configuration_required,
        configuration_message,
        remotes: detail.remotes.clone(),
        packages: detail.packages.clone(),
        website_url: detail.website_url.clone(),
        repository: detail.repository.clone(),
        meta: entry.meta.clone(),
    }
}

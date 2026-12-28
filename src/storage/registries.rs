use crate::config::{normalize_server_url, slugify_identifier};
use crate::error::AppError;
use crate::paths::AppPaths;
use crate::storage::{acquire_exclusive_lock, atomic_write_bytes};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use url::Url;

/// Strictly non-sensitive MCP Registry source metadata persisted in registries.json.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RegistryRecord {
    pub name: String,
    pub base_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_provider: Option<String>,
    #[serde(default)]
    pub insecure: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RegistriesConfig {
    pub registries: BTreeMap<String, RegistryRecord>,
}

#[derive(Debug, Clone)]
pub struct RegistryStore {
    pub paths: AppPaths,
}

impl RegistryStore {
    pub fn new(paths: AppPaths) -> Self {
        Self { paths }
    }

    fn read_or_default(path: &Path) -> Result<RegistriesConfig, AppError> {
        match std::fs::read(path) {
            Ok(bytes) if bytes.is_empty() => Ok(RegistriesConfig::default()),
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| {
                AppError::server(
                    format!("Corrupted state file `{}`: {e}", path.display()),
                    Some("Inspect or clean registries with `tea-mcp clean --registries`.".into()),
                )
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(RegistriesConfig::default()),
            Err(e) => Err(AppError::server(
                format!("Failed to read `{}`: {e}", path.display()),
                None,
            )),
        }
    }

    pub fn load(&self) -> Result<RegistriesConfig, AppError> {
        let _lock = acquire_exclusive_lock(&self.paths.registries_lock_file())?;
        Self::read_or_default(&self.paths.registries_file())
    }

    pub fn update<F, R>(&self, f: F) -> Result<R, AppError>
    where
        F: FnOnce(&mut RegistriesConfig) -> Result<R, AppError>,
    {
        let _lock = acquire_exclusive_lock(&self.paths.registries_lock_file())?;
        let data_path = self.paths.registries_file();
        let mut cfg = Self::read_or_default(&data_path)?;
        let out = f(&mut cfg)?;
        let bytes = serde_json::to_vec_pretty(&cfg)
            .map_err(|e| AppError::server(format!("Failed to serialize registries: {e}"), None))?;
        atomic_write_bytes(&data_path, &bytes, false)?;
        Ok(out)
    }

    pub fn reset(&self) -> Result<(), AppError> {
        let _lock = acquire_exclusive_lock(&self.paths.registries_lock_file())?;
        let data_path = self.paths.registries_file();
        let bytes = serde_json::to_vec_pretty(&RegistriesConfig::default())
            .map_err(|e| AppError::server(format!("Failed to serialize registries: {e}"), None))?;
        atomic_write_bytes(&data_path, &bytes, false)
    }
}

/// Validate a named registry alias so it never collides with URLs or `registry:<alias>/<server>`.
pub fn validate_registry_name(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(AppError::usage(
            "Registry name must be 1..=64 characters.",
            Some("Use letters, digits, `.`, `_`, or `-`, e.g. `obot`.".into()),
        ));
    }
    let mut chars = trimmed.chars();
    let first_ok = chars.next().is_some_and(|c| c.is_ascii_alphanumeric());
    let rest_ok = chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if !first_ok || !rest_ok {
        return Err(AppError::usage(
            format!("Invalid registry name `{raw}`."),
            Some("Registry names must start with an alphanumeric character and use only `A-Za-z0-9._-`.".into()),
        ));
    }
    Ok(trimmed.to_string())
}

/// Normalize a registry base URL (accepting platform roots or `/v0.1` / `/v0.1/servers` endpoints).
pub fn normalize_registry_base_url(raw: &str) -> Result<String, AppError> {
    let normalized = normalize_server_url(raw)?;
    let mut parsed = Url::parse(&normalized)
        .map_err(|e| AppError::usage(format!("Invalid registry URL `{raw}`: {e}"), None))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AppError::usage(
            "Registry URL must not contain user info credentials.",
            Some(
                "Store credentials via `tea-mcp auth login` instead of embedding them in the URL."
                    .into(),
            ),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(AppError::usage(
            "Registry URL must not include a query string or fragment.",
            Some("Provide the base URL, e.g. `https://obot.example.com`.".into()),
        ));
    }

    let stripped_path = {
        let trimmed_path = parsed.path().trim_end_matches('/');
        trimmed_path
            .strip_suffix("/v0.1/servers")
            .or_else(|| trimmed_path.strip_suffix("/v0.1"))
            .unwrap_or(trimmed_path)
            .to_string()
    };
    parsed.set_path(&stripped_path);

    Ok(parsed.to_string().trim_end_matches('/').to_string())
}

/// Build the canonical `/v0.1/servers` resource URL for a normalized registry base URL.
pub fn registry_servers_url(base_url: &str) -> String {
    format!("{}/v0.1/servers", base_url.trim_end_matches('/'))
}

/// Derive a clean, readable session slug from registry metadata (`title` preferred over `name` tail).
/// If `title` contains no ASCII slug characters (e.g. purely non-ASCII), falls back to `server_name` tail.
pub fn derive_registry_session_name(title: Option<&str>, server_name: &str) -> String {
    if let Some(slug) = title
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(|t| slugify_identifier(t, ""))
        .filter(|s| !s.is_empty())
    {
        return slug;
    }
    let tail = server_name
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(server_name);
    slugify_identifier(tail, "mcp-server")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn validates_registry_names_and_rejects_url_separators() {
        assert_eq!(validate_registry_name("obot").unwrap(), "obot");
        assert_eq!(
            validate_registry_name("corp.mcp_01-prod").unwrap(),
            "corp.mcp_01-prod"
        );
        for bad in ["", " ", "-bad", "a/b", "a:b", "https://obot.example.com"] {
            assert!(
                validate_registry_name(bad).is_err(),
                "expected `{bad}` to fail"
            );
        }
    }

    #[test]
    fn normalizes_registry_base_urls_across_root_and_v01_forms() {
        assert_eq!(
            normalize_registry_base_url("https://obot.example.com/").unwrap(),
            "https://obot.example.com"
        );
        assert_eq!(
            normalize_registry_base_url("https://obot.example.com/v0.1/servers/").unwrap(),
            "https://obot.example.com"
        );
        assert_eq!(
            normalize_registry_base_url("https://obot.example.com/v0.1").unwrap(),
            "https://obot.example.com"
        );
        assert_eq!(
            normalize_registry_base_url("https://corp.example.com/obot/v0.1/servers").unwrap(),
            "https://corp.example.com/obot"
        );
        assert_eq!(
            registry_servers_url("https://obot.example.com"),
            "https://obot.example.com/v0.1/servers"
        );
        assert!(normalize_registry_base_url("https://user:pass@obot.example.com").is_err());
        assert!(normalize_registry_base_url("https://obot.example.com?search=a").is_err());
        assert!(normalize_registry_base_url("https://obot.example.com#frag").is_err());
    }

    #[test]
    fn derives_readable_registry_session_names() {
        assert_eq!(
            derive_registry_session_name(Some("GitHub Enterprise"), "com.example.obot/vmcp1abc"),
            "github-enterprise"
        );
        assert_eq!(
            derive_registry_session_name(None, "com.example.obot/vmcp1abc"),
            "vmcp1abc"
        );
        assert_eq!(
            derive_registry_session_name(Some("知识库"), "com.example.obot/vmcp1kb"),
            "vmcp1kb"
        );
    }

    #[test]
    fn registry_store_persists_atomically() {
        let dir = TempDir::new().unwrap();
        let store = RegistryStore::new(AppPaths::resolve(Some(dir.path().to_path_buf())));
        assert!(store.load().unwrap().registries.is_empty());

        let now = Utc::now();
        store
            .update(|cfg| {
                cfg.registries.insert(
                    "obot".into(),
                    RegistryRecord {
                        name: "obot".into(),
                        base_url: "https://obot.example.com".into(),
                        profile: Some("default".into()),
                        credential_provider: None,
                        insecure: false,
                        created_at: now,
                        updated_at: now,
                    },
                );
                Ok(())
            })
            .unwrap();
        let loaded = store.load().unwrap();
        assert_eq!(loaded.registries.len(), 1);
        assert_eq!(
            loaded.registries["obot"].base_url,
            "https://obot.example.com"
        );
    }
}

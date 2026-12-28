use std::collections::BTreeMap;
use std::path::Path;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::AppError;
use crate::paths::{AppPaths, SENSITIVE_TEA_MCP_ENV_VARS};
use crate::storage::{acquire_exclusive_lock, atomic_write_bytes};

pub const DEFAULT_PROVIDER_TIMEOUT_SECS: u64 = 30;
pub const DEFAULT_PROVIDER_LOGIN_TIMEOUT_SECS: u64 = 300;
pub const MAX_PROVIDER_TIMEOUT_SECS: u64 = 300;
pub const MAX_PROVIDER_LOGIN_TIMEOUT_SECS: u64 = 900;

fn default_timeout_secs() -> u64 {
    DEFAULT_PROVIDER_TIMEOUT_SECS
}

fn default_login_timeout_secs() -> u64 {
    DEFAULT_PROVIDER_LOGIN_TIMEOUT_SECS
}

/// Strictly non-sensitive external credential provider configuration persisted in
/// `<TEA_MCP_HOME>/credential-providers.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CredentialProviderRecord {
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub config: Map<String, Value>,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default = "default_login_timeout_secs")]
    pub login_timeout_secs: u64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CredentialProvidersConfig {
    pub providers: BTreeMap<String, CredentialProviderRecord>,
}

#[derive(Debug, Clone)]
pub struct ProviderStore {
    pub paths: AppPaths,
}

impl ProviderStore {
    pub fn new(paths: AppPaths) -> Self {
        Self { paths }
    }

    fn read_or_default(path: &Path) -> Result<CredentialProvidersConfig, AppError> {
        match std::fs::read(path) {
            Ok(bytes) if bytes.is_empty() => Ok(CredentialProvidersConfig::default()),
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| {
                AppError::server(
                    format!("Corrupted state file `{}`: {e}", path.display()),
                    Some("Inspect or clean providers with `tea-mcp clean --providers`.".into()),
                )
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Ok(CredentialProvidersConfig::default())
            }
            Err(e) => Err(AppError::server(
                format!("Failed to read `{}`: {e}", path.display()),
                None,
            )),
        }
    }

    pub fn load(&self) -> Result<CredentialProvidersConfig, AppError> {
        let _lock = acquire_exclusive_lock(&self.paths.providers_lock_file())?;
        Self::read_or_default(&self.paths.providers_file())
    }

    pub fn get(&self, name: &str) -> Result<Option<CredentialProviderRecord>, AppError> {
        let cfg = self.load()?;
        Ok(cfg.providers.get(name.trim()).cloned())
    }

    pub fn update<F, R>(&self, f: F) -> Result<R, AppError>
    where
        F: FnOnce(&mut CredentialProvidersConfig) -> Result<R, AppError>,
    {
        let _lock = acquire_exclusive_lock(&self.paths.providers_lock_file())?;
        let data_path = self.paths.providers_file();
        let mut cfg = Self::read_or_default(&data_path)?;
        let out = f(&mut cfg)?;
        let bytes = serde_json::to_vec_pretty(&cfg).map_err(|e| {
            AppError::server(
                format!("Failed to serialize credential providers: {e}"),
                None,
            )
        })?;
        atomic_write_bytes(&data_path, &bytes, true)?;
        Ok(out)
    }

    pub fn reset(&self) -> Result<(), AppError> {
        let _lock = acquire_exclusive_lock(&self.paths.providers_lock_file())?;
        let data_path = self.paths.providers_file();
        let bytes =
            serde_json::to_vec_pretty(&CredentialProvidersConfig::default()).map_err(|e| {
                AppError::server(
                    format!("Failed to serialize credential providers: {e}"),
                    None,
                )
            })?;
        atomic_write_bytes(&data_path, &bytes, true)
    }
}

pub fn validate_provider_name(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(AppError::usage(
            "Credential provider name must be 1..=64 characters.",
            Some("Use letters, digits, `.`, `_`, or `-`, e.g. `corp-sso`.".into()),
        ));
    }
    let mut chars = trimmed.chars();
    let first_ok = chars.next().is_some_and(|c| c.is_ascii_alphanumeric());
    let rest_ok = chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if !first_ok || !rest_ok {
        return Err(AppError::usage(
            format!("Invalid credential provider name `{raw}`."),
            Some(
                "Provider names must start with an alphanumeric character and use only `A-Za-z0-9._-`."
                    .into(),
            ),
        ));
    }
    Ok(trimmed.to_string())
}

pub fn validate_provider_command(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::usage(
            "Credential provider `--command` cannot be empty.",
            Some("Provide an executable path or binary name on PATH.".into()),
        ));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(AppError::usage(
            "Credential provider `--command` contains disallowed control characters.",
            None,
        ));
    }
    Ok(trimmed.to_string())
}

pub fn parse_provider_env_pairs(pairs: &[String]) -> Result<BTreeMap<String, String>, AppError> {
    let mut out = BTreeMap::new();
    for pair in pairs {
        let Some((raw_k, v)) = pair.split_once('=') else {
            return Err(AppError::usage(
                format!("Invalid `--env` entry `{pair}`: expected `KEY=VALUE`."),
                None,
            ));
        };
        let k = raw_k.trim();
        if k.is_empty() || k.contains('\0') || k.chars().any(|c| c.is_control()) {
            return Err(AppError::usage(
                format!("Invalid environment variable name `{raw_k}`."),
                None,
            ));
        }
        if SENSITIVE_TEA_MCP_ENV_VARS
            .iter()
            .any(|s| s.eq_ignore_ascii_case(k))
        {
            return Err(AppError::usage(
                format!(
                    "Refusing to store sensitive tea-mcp environment variable `{k}` on a credential provider."
                ),
                Some("Store only non-secret configuration in provider env.".into()),
            ));
        }
        if v.contains('\0') {
            return Err(AppError::usage(
                format!("Environment variable `{k}` contains a NUL byte."),
                None,
            ));
        }
        out.insert(k.to_string(), v.to_string());
    }
    Ok(out)
}

pub fn parse_provider_config_json(raw: Option<&str>) -> Result<Map<String, Value>, AppError> {
    let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(Map::new());
    };
    let parsed: Value = serde_json::from_str(text).map_err(|e| {
        AppError::usage(
            format!("Invalid `--config-json` payload: {e}"),
            Some("Provide a valid JSON object, e.g. `{\"authProvider\":\"github\"}`.".into()),
        )
    })?;
    match parsed {
        Value::Object(map) => Ok(map),
        _ => Err(AppError::usage(
            "`--config-json` must be a JSON object.",
            Some("Example: `--config-json '{\"noExpiration\":false}'`.".into()),
        )),
    }
}

pub fn validate_provider_timeouts(
    timeout_secs: u64,
    login_timeout_secs: u64,
) -> Result<(u64, u64), AppError> {
    if timeout_secs == 0 || timeout_secs > MAX_PROVIDER_TIMEOUT_SECS {
        return Err(AppError::usage(
            format!("`--timeout` must be between 1 and {MAX_PROVIDER_TIMEOUT_SECS} seconds."),
            None,
        ));
    }
    if !(5..=MAX_PROVIDER_LOGIN_TIMEOUT_SECS).contains(&login_timeout_secs) {
        return Err(AppError::usage(
            format!(
                "`--login-timeout` must be between 5 and {MAX_PROVIDER_LOGIN_TIMEOUT_SECS} seconds."
            ),
            None,
        ));
    }
    Ok((timeout_secs, login_timeout_secs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn validates_provider_names_commands_env_and_config() {
        assert_eq!(
            validate_provider_name("corp-sso_1.0").unwrap(),
            "corp-sso_1.0"
        );
        for bad in ["", "-bad", "a/b", "a:b", "with space"] {
            assert!(validate_provider_name(bad).is_err());
        }
        assert!(validate_provider_command("").is_err());
        assert!(validate_provider_command("bad\ncmd").is_err());
        assert!(parse_provider_env_pairs(&["TEA_MCP_STORE_PASSPHRASE=123".into()]).is_err());
        assert!(parse_provider_env_pairs(&["NO_EQUALS".into()]).is_err());
        let env = parse_provider_env_pairs(&["FOO=bar=baz".into()]).unwrap();
        assert_eq!(env.get("FOO").map(String::as_str), Some("bar=baz"));
        assert!(parse_provider_config_json(Some("[1,2]")).is_err());
        let cfg = parse_provider_config_json(Some(r#"{"region":"us-east-1"}"#)).unwrap();
        assert_eq!(cfg["region"], "us-east-1");
    }

    #[test]
    fn provider_store_persists_atomically_and_resets() {
        let dir = TempDir::new().unwrap();
        let store = ProviderStore::new(AppPaths::resolve(Some(dir.path().to_path_buf())));
        assert!(store.load().unwrap().providers.is_empty());

        let now = Utc::now();
        store
            .update(|cfg| {
                cfg.providers.insert(
                    "custom".into(),
                    CredentialProviderRecord {
                        name: "custom".into(),
                        command: "/usr/local/bin/cred-plugin".into(),
                        args: vec!["--v1".into()],
                        env: BTreeMap::new(),
                        config: Map::new(),
                        timeout_secs: DEFAULT_PROVIDER_TIMEOUT_SECS,
                        login_timeout_secs: DEFAULT_PROVIDER_LOGIN_TIMEOUT_SECS,
                        created_at: now,
                        updated_at: now,
                    },
                );
                Ok(())
            })
            .unwrap();
        let loaded = store.get("custom").unwrap().expect("provider stored");
        assert_eq!(loaded.command, "/usr/local/bin/cred-plugin");
        store.reset().unwrap();
        assert!(store.load().unwrap().providers.is_empty());
    }
}

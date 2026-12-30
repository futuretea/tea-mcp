use crate::config::normalize_server_url;
use crate::error::{AppError, RedactedSecret, register_secret_in_sink};
use crate::storage::credentials::{CredentialBackend, auth_slot};
use crate::storage::sessions::ProfilesRegistry;
use chrono::{DateTime, Utc};
use http::header::HeaderValue;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, RwLock};
use url::Url;

pub const GRANT_BEARER: &str = "bearer";

/// Canonical profile key binding a profile strictly to `(origin + path, profile_name)`.
pub fn canonical_profile_key(server_url: &str, profile: &str) -> Result<String, AppError> {
    let normalized = normalize_server_url(server_url)?;
    let url =
        Url::parse(&normalized).map_err(|e| AppError::usage(format!("Invalid URL: {e}"), None))?;
    let origin = url.origin().ascii_serialization();
    let path = url.path().trim_end_matches('/');
    Ok(format!("{origin}{path}#{profile}"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredBearerCredential {
    kind: String,
    token: RedactedSecret,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedProfileTarget {
    pub key: String,
    pub server_url: String,
    pub profile: String,
    pub grant: String,
    pub provider: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
    pub from_origin_fallback: bool,
}

/// Origin-root profile key `{origin}#{profile}` (empty path) used strictly for same-origin bearer fallback.
pub fn origin_root_profile_key(server_url: &str, profile: &str) -> Result<String, AppError> {
    let normalized = normalize_server_url(server_url)?;
    let url =
        Url::parse(&normalized).map_err(|e| AppError::usage(format!("Invalid URL: {e}"), None))?;
    Ok(format!("{}#{profile}", url.origin().ascii_serialization()))
}

/// Resolve an auth profile for `server_url` and `profile`.
///
/// Lookup order:
/// 1. Exact `origin+path#profile` match (any grant: OAuth or bearer).
/// 2. Same-origin root `origin#profile` fallback ONLY when its stored grant is `bearer`.
///
/// OAuth profiles never fall back across paths, and cross-origin fallback is impossible because
/// lookup derives the origin exclusively from `server_url`.
pub fn resolve_profile_target(
    server_url: &str,
    profile: &str,
    profiles: &ProfilesRegistry,
) -> Result<Option<ResolvedProfileTarget>, AppError> {
    let exact_key = canonical_profile_key(server_url, profile)?;
    if let Some(meta) = profiles.profiles.get(&exact_key) {
        return Ok(Some(ResolvedProfileTarget {
            key: exact_key,
            server_url: meta.server_url.clone(),
            profile: meta.profile.clone(),
            grant: meta.grant.clone(),
            provider: meta.provider.clone(),
            expires_at: meta.expires_at,
            updated_at: meta.updated_at,
            from_origin_fallback: false,
        }));
    }

    let origin_key = origin_root_profile_key(server_url, profile)?;
    if origin_key != exact_key
        && let Some(meta) = profiles.profiles.get(&origin_key)
        && meta.grant == GRANT_BEARER
    {
        return Ok(Some(ResolvedProfileTarget {
            key: origin_key,
            server_url: meta.server_url.clone(),
            profile: meta.profile.clone(),
            grant: meta.grant.clone(),
            provider: None,
            expires_at: meta.expires_at,
            updated_at: meta.updated_at,
            from_origin_fallback: true,
        }));
    }

    Ok(None)
}

pub fn validate_bearer_token(raw: &RedactedSecret) -> Result<RedactedSecret, AppError> {
    let token = raw.expose();
    if token.trim().is_empty() {
        return Err(AppError::usage(
            "Bearer token cannot be empty or whitespace-only.",
            Some("Provide a non-empty token via `--token-stdin` or `TEA_MCP_BEARER_TOKEN`.".into()),
        ));
    }
    if token.chars().any(|c| c.is_control()) {
        return Err(AppError::usage(
            "Bearer token contains disallowed control characters.",
            Some("Provide a single-line token without newline or control characters.".into()),
        ));
    }
    let header_val = format!("Bearer {token}");
    HeaderValue::from_str(&header_val).map_err(|_| {
        AppError::usage(
            "Bearer token is not valid in an HTTP `Authorization` header.",
            Some("Ensure the token contains only valid HTTP header characters.".into()),
        )
    })?;
    Ok(RedactedSecret::new(token.to_string()))
}

pub async fn save_bearer_credential(
    profile_key: &str,
    token: &RedactedSecret,
    backend: Arc<dyn CredentialBackend>,
) -> Result<(), AppError> {
    let payload = StoredBearerCredential {
        kind: GRANT_BEARER.to_string(),
        token: token.clone(),
    };
    let encoded = serde_json::to_string(&payload).map_err(|e| {
        AppError::server(format!("Failed to serialize bearer credential: {e}"), None)
    })?;
    let slot = auth_slot(profile_key);
    tokio::task::spawn_blocking(move || backend.set_secret(&slot, &RedactedSecret::new(encoded)))
        .await
        .map_err(|e| AppError::server(format!("join error: {e}"), None))??;
    Ok(())
}

pub async fn load_bearer_credential(
    profile_key: &str,
    backend: Arc<dyn CredentialBackend>,
    secret_sink: Option<Arc<RwLock<Vec<String>>>>,
) -> Result<Option<RedactedSecret>, AppError> {
    let slot = auth_slot(profile_key);
    let raw = tokio::task::spawn_blocking(move || backend.get_secret(&slot))
        .await
        .map_err(|e| AppError::server(format!("join error: {e}"), None))??;
    let Some(secret) = raw else {
        return Ok(None);
    };
    let parsed: StoredBearerCredential = serde_json::from_str(secret.expose()).map_err(|_| {
        AppError::auth(
            format!("Stored credential for `{profile_key}` is not a valid bearer token payload."),
            Some("Re-authenticate with `tea-mcp auth login <server-url> --token-stdin --grant bearer`.".into()),
        )
    })?;
    if parsed.kind != GRANT_BEARER {
        return Err(AppError::auth(
            format!("Stored credential kind mismatch for `{profile_key}`."),
            Some("Re-authenticate with `tea-mcp auth login`.".into()),
        ));
    }
    let validated = validate_bearer_token(&parsed.token)?;
    if let Some(sink) = &secret_sink {
        register_secret_in_sink(sink, validated.expose());
    }
    Ok(Some(validated))
}

pub fn is_local_credential_store_error(lower: &str) -> bool {
    [
        "keychain",
        "master key",
        "vault-master-key",
        "encrypted vault",
        "decrypt",
        "passphrase",
        "credentials.enc",
        "keychain-vault.enc",
        "encrypted-file",
        "credential store",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::args::EncryptedKeySource;
    use crate::paths::AppPaths;
    use crate::storage::credentials::EncryptedFileBackend;
    use crate::storage::sessions::AuthProfileMeta;
    use tempfile::TempDir;

    fn sample_meta(url: &str, profile: &str, grant: &str) -> (String, AuthProfileMeta) {
        let key = canonical_profile_key(url, profile).unwrap();
        let meta = AuthProfileMeta {
            key: key.clone(),
            profile: profile.to_string(),
            server_url: url.to_string(),
            issuer: None,
            grant: grant.to_string(),
            provider: None,
            account: None,
            scopes: vec![],
            expires_at: None,
            store_backend: "encrypted-file".into(),
            updated_at: Utc::now(),
        };
        (key, meta)
    }

    #[test]
    fn resolves_exact_first_and_only_falls_back_to_same_origin_root_bearer() {
        let mut reg = ProfilesRegistry::default();
        let (root_k, root_m) = sample_meta("https://obot.example.com", "default", GRANT_BEARER);
        reg.profiles.insert(root_k.clone(), root_m);
        let (oauth_k, oauth_m) = sample_meta(
            "https://obot.example.com/mcp-connect/vmcp-oauth",
            "default",
            "authorization-code",
        );
        reg.profiles.insert(oauth_k.clone(), oauth_m);

        // Same-origin subpaths fall back to root bearer.
        let hit_registry =
            resolve_profile_target("https://obot.example.com/v0.1/servers", "default", &reg)
                .unwrap()
                .expect("should hit origin root bearer");
        assert_eq!(hit_registry.key, root_k);
        assert!(hit_registry.from_origin_fallback);

        let hit_vmcp = resolve_profile_target(
            "https://obot.example.com/mcp-connect/vmcp-bearer",
            "default",
            &reg,
        )
        .unwrap()
        .expect("should hit origin root bearer");
        assert_eq!(hit_vmcp.key, root_k);
        assert!(hit_vmcp.from_origin_fallback);

        // Exact OAuth profile beats origin root bearer.
        let hit_exact = resolve_profile_target(
            "https://obot.example.com/mcp-connect/vmcp-oauth",
            "default",
            &reg,
        )
        .unwrap()
        .expect("should hit exact oauth");
        assert_eq!(hit_exact.key, oauth_k);
        assert_eq!(hit_exact.grant, "authorization-code");
        assert!(!hit_exact.from_origin_fallback);

        // Cross-origin (different host, port, or scheme) NEVER falls back.
        for other in [
            "https://other.example.com/mcp-connect/vmcp1",
            "https://obot.example.com:8443/mcp-connect/vmcp1",
            "http://obot.example.com/mcp-connect/vmcp1",
        ] {
            assert!(
                resolve_profile_target(other, "default", &reg)
                    .unwrap()
                    .is_none(),
                "cross-origin target `{other}` must NOT inherit bearer token"
            );
        }
    }

    #[test]
    fn oauth_root_profile_never_falls_back_to_subpaths() {
        let mut reg = ProfilesRegistry::default();
        let (root_k, root_m) =
            sample_meta("https://obot.example.com", "default", "authorization-code");
        reg.profiles.insert(root_k, root_m);

        assert!(
            resolve_profile_target(
                "https://obot.example.com/mcp-connect/vmcp1",
                "default",
                &reg
            )
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn rejects_empty_and_control_char_bearer_tokens() {
        assert!(validate_bearer_token(&RedactedSecret::new("")).is_err());
        assert!(validate_bearer_token(&RedactedSecret::new("   ")).is_err());
        assert!(validate_bearer_token(&RedactedSecret::new("tok\r\nX-Inject: 1")).is_err());
        assert_eq!(
            validate_bearer_token(&RedactedSecret::new("ok1-abc_123"))
                .unwrap()
                .expose(),
            "ok1-abc_123"
        );
    }

    #[tokio::test]
    async fn saves_loads_and_registers_bearer_token_in_secret_sink() {
        let dir = TempDir::new().unwrap();
        let paths = AppPaths::resolve(Some(dir.path().to_path_buf()));
        let backend: Arc<dyn CredentialBackend> = Arc::new(EncryptedFileBackend::new(
            paths,
            EncryptedKeySource::Passphrase(RedactedSecret::new("test-pass")),
        ));
        let key = "https://obot.example.com#default";
        let tok = RedactedSecret::new("ok1-secret-token-value");
        save_bearer_credential(key, &tok, Arc::clone(&backend))
            .await
            .unwrap();

        let sink = Arc::new(RwLock::new(Vec::new()));
        let loaded = load_bearer_credential(key, backend, Some(Arc::clone(&sink)))
            .await
            .unwrap()
            .expect("bearer loaded");
        assert_eq!(loaded.expose(), "ok1-secret-token-value");
        assert!(
            sink.read()
                .unwrap()
                .iter()
                .any(|s| s == "ok1-secret-token-value")
        );
    }
}

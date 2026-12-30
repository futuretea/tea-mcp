#[allow(dead_code)]
mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{any, get, post};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rmcp::transport::auth::{CredentialStore, OAuthTokenResponse, StoredCredentials};
use serde_json::{Value, json};
use tea_mcp::auth::canonical_profile_key;
use tea_mcp::auth::store::ProfileCredentialStore;
use tea_mcp::cli::args::EncryptedKeySource;
use tea_mcp::error::RedactedSecret;
use tea_mcp::paths::AppPaths;
use tea_mcp::storage::credentials::{CredentialBackend, EncryptedFileBackend};
use tea_mcp::storage::sessions::{AuthProfileMeta, SessionStore};
use tempfile::TempDir;

const TEST_ENVS: &[(&str, &str)] = &[
    ("TEA_MCP_CREDENTIAL_STORE", "encrypted-file"),
    ("TEA_MCP_STORE_PASSPHRASE", "lifecycle-diag-pass"),
];

#[tokio::test]
async fn boolish_env_vars_accept_numeric_and_named_booleans_and_reject_invalid() {
    let home = TempDir::new().unwrap();

    // TEA_MCP_NO_PROMPT=1 and TEA_MCP_JSON=1 must parse cleanly (regression for clap strict bool).
    let out = common::run_cli(
        home.path(),
        None,
        &["session", "list"],
        &[
            ("TEA_MCP_NO_PROMPT", "1"),
            ("TEA_MCP_JSON", "1"),
            ("TEA_MCP_VERBOSE", "0"),
        ],
        None,
    )
    .await;
    assert!(
        out.status.success(),
        "TEA_MCP_NO_PROMPT=1 must succeed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("TEA_MCP_JSON=1 emits JSON");
    assert_eq!(parsed, json!([]));

    // Named boolish literals (yes/no/on/off) must also parse cleanly.
    let named = common::run_cli(
        home.path(),
        None,
        &["session", "list"],
        &[
            ("TEA_MCP_NO_PROMPT", "yes"),
            ("TEA_MCP_JSON", "on"),
            ("TEA_MCP_VERBOSE", "off"),
        ],
        None,
    )
    .await;
    assert!(named.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&named.stdout).unwrap(),
        json!([])
    );

    // TEA_MCP_NO_PROMPT=1 must still enforce PromptGate fail-closed on mediated OAuth login.
    let blocked = common::run_cli(
        home.path(),
        None,
        &[
            "auth",
            "login",
            "https://mcp.example.com/mcp",
            "--progress-jsonl",
            "--redirect-url-stdin",
            "--json",
        ],
        &[("TEA_MCP_NO_PROMPT", "1")],
        None,
    )
    .await;
    assert_eq!(blocked.status.code(), Some(1));
    let err: Value = serde_json::from_slice(&blocked.stderr).expect("json error");
    assert_eq!(err["error"]["category"], "usage");
    let msg = err["error"]["message"].as_str().unwrap_or("");
    assert!(
        msg.to_lowercase().contains("no-prompt") || msg.to_lowercase().contains("interactive"),
        "PromptGate refusal must mention interactive/no-prompt, got: {msg}"
    );

    // Invalid value still fails closed with exit 1 and emits JSON error when TEA_MCP_JSON=1.
    let invalid = common::run_cli(
        home.path(),
        None,
        &["session", "list"],
        &[("TEA_MCP_NO_PROMPT", "maybe"), ("TEA_MCP_JSON", "1")],
        None,
    )
    .await;
    assert_eq!(invalid.status.code(), Some(1));
    let invalid_err: Value =
        serde_json::from_slice(&invalid.stderr).expect("TEA_MCP_JSON=1 formats parse error JSON");
    assert_eq!(invalid_err["error"]["category"], "usage");
}

#[tokio::test]
async fn oauth_background_refresh_syncs_auth_list_expires_at_and_reuses_live_bridge() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let mcp_url = format!("{base}/mcp");
    let refresh_calls = Arc::new(AtomicUsize::new(0));
    let refresh_calls_route = Arc::clone(&refresh_calls);
    let base_meta = base.clone();

    let app = Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get(move || {
                let b = base_meta.clone();
                async move {
                    axum::Json(json!({
                        "issuer": b,
                        "authorization_endpoint": format!("{b}/authorize"),
                        "token_endpoint": format!("{b}/token"),
                        "grant_types_supported": ["authorization_code", "refresh_token"],
                        "response_types_supported": ["code"],
                        "code_challenge_methods_supported": ["S256"]
                    }))
                }
            }),
        )
        .route(
            "/token",
            post(move || {
                let calls = Arc::clone(&refresh_calls_route);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    axum::Json(json!({
                        "access_token": "fresh-oauth-access-token-7200",
                        "token_type": "Bearer",
                        "expires_in": 7200,
                        "refresh_token": "rotated-oauth-refresh-token"
                    }))
                }
            }),
        )
        .route(
            "/mcp",
            any(|headers: HeaderMap, body: String| async move {
                let auth = headers
                    .get(axum::http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth != "Bearer fresh-oauth-access-token-7200" {
                    return (
                        StatusCode::UNAUTHORIZED,
                        [(axum::http::header::WWW_AUTHENTICATE, "Bearer realm=\"mcp\"")],
                        "unauthorized".to_string(),
                    );
                }
                let rpc: Value = serde_json::from_str(&body).unwrap_or(json!({}));
                let method = rpc["method"].as_str().unwrap_or("");
                let id = rpc.get("id").cloned().unwrap_or(Value::Null);
                let resp = match method {
                    "initialize" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "protocolVersion": "2025-11-25",
                            "capabilities": { "tools": {} },
                            "serverInfo": { "name": "refresh-mcp", "version": "1.0.0" }
                        }
                    }),
                    "notifications/initialized" => {
                        return (
                            StatusCode::ACCEPTED,
                            [(axum::http::header::CONTENT_TYPE, "application/json")],
                            String::new(),
                        );
                    }
                    "tools/list" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "tools": [] }
                    }),
                    _ => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32601, "message": format!("unsupported {method}") }
                    }),
                };
                (
                    StatusCode::OK,
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    resp.to_string(),
                )
            }),
        );
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let home = TempDir::new().unwrap();
    let paths = AppPaths::resolve(Some(home.path().to_path_buf()));
    paths.ensure_dirs().unwrap();
    let key = canonical_profile_key(&mcp_url, "default").unwrap();
    let backend: Arc<dyn CredentialBackend> = Arc::new(EncryptedFileBackend::new(
        paths.clone(),
        EncryptedKeySource::Passphrase(RedactedSecret::new("lifecycle-diag-pass")),
    ));

    // Seed an already-expiring token (received 120s ago with 60s TTL) + old expires_at in profiles.json.
    let now_epoch = Utc::now().timestamp().max(0) as u64;
    let old_exp = Utc::now() - ChronoDuration::seconds(60);
    let sessions = SessionStore::new(paths.clone());
    sessions
        .update_profiles(|reg| {
            reg.profiles.insert(
                key.clone(),
                AuthProfileMeta {
                    key: key.clone(),
                    profile: "default".into(),
                    server_url: mcp_url.clone(),
                    issuer: Some(base.clone()),
                    grant: "authorization-code".into(),
                    provider: None,
                    account: None,
                    scopes: vec![],
                    expires_at: Some(old_exp),
                    store_backend: "encrypted-file".into(),
                    updated_at: Utc::now() - ChronoDuration::minutes(10),
                },
            );
            Ok(())
        })
        .unwrap();

    let token: OAuthTokenResponse = serde_json::from_value(json!({
        "access_token": "stale-oauth-access-token",
        "token_type": "Bearer",
        "expires_in": 60,
        "refresh_token": "initial-oauth-refresh-token"
    }))
    .unwrap();
    let cred_store = ProfileCredentialStore::new(&key, paths.clone(), backend);
    cred_store
        .save(
            StoredCredentials::new(
                "test-client".into(),
                Some(token),
                vec![],
                Some(now_epoch.saturating_sub(120)),
            )
            .with_issuer(Some(base.clone())),
        )
        .await
        .unwrap();

    let ensure_payload = json!({
        "name": "refresh-demo",
        "target": { "kind": "http", "url": mcp_url },
        "profile": "default",
        "autoOauth": true
    })
    .to_string();

    let out1 = common::run_cli(
        home.path(),
        None,
        &["session", "ensure", "--from-stdin", "--json"],
        TEST_ENVS,
        Some(&ensure_payload),
    )
    .await;
    assert!(
        out1.status.success(),
        "ensure with expiring OAuth token should refresh & connect: stderr={}",
        String::from_utf8_lossy(&out1.stderr)
    );
    assert!(
        refresh_calls.load(Ordering::SeqCst) >= 1,
        "expected OAuth refresh endpoint to be called"
    );
    let j1: Value = serde_json::from_slice(&out1.stdout).expect("cold ensure json");
    assert_eq!(j1["status"], "connected");

    // auth list --json MUST now show the renewed expiresAt (~7200s from now), not the stale one!
    let listed = common::run_cli(
        home.path(),
        None,
        &["auth", "list", "--json"],
        TEST_ENVS,
        None,
    )
    .await;
    assert!(listed.status.success());
    let rows: Value = serde_json::from_slice(&listed.stdout).expect("auth list json");
    let exp_str = rows[0]["expiresAt"].as_str().expect("expiresAt string");
    let renewed_exp = DateTime::parse_from_rfc3339(exp_str)
        .expect("valid RFC3339")
        .with_timezone(&Utc);
    assert!(
        renewed_exp > Utc::now() + ChronoDuration::seconds(3600),
        "auth list expiresAt must reflect refreshed token (expected >+1h, got {exp_str})"
    );
    // Cold-connect `session ensure` payload must ALREADY return the refreshed authExpiresAt!
    assert_eq!(j1["authExpiresAt"].as_str(), Some(exp_str));

    // Subsequent session ensure MUST reuse the live bridge and expose updated authExpiresAt.
    let out2 = common::run_cli(
        home.path(),
        None,
        &["session", "ensure", "--from-stdin", "--json"],
        TEST_ENVS,
        Some(&ensure_payload),
    )
    .await;
    assert!(out2.status.success());
    let j2: Value = serde_json::from_slice(&out2.stdout).expect("ensure json");
    assert_eq!(j2["status"], "reused");
    assert_eq!(j2["authExpiresAt"].as_str(), Some(exp_str));

    let _ = common::run_cli(
        home.path(),
        None,
        &["session", "close", "refresh-demo"],
        TEST_ENVS,
        None,
    )
    .await;
    srv.abort();
}

#[tokio::test]
async fn slow_upstream_startup_records_phase_logs_and_hung_bridge_reports_redacted_timeout_diagnostics()
 {
    // Part 1: Stall HTTP MCP server exceeds timeoutSecs=5 -> child exits cleanly with startup phase logs.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().fallback(any(|| async {
        tokio::time::sleep(Duration::from_secs(30)).await;
        StatusCode::OK
    }));
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let home = TempDir::new().unwrap();
    let payload = json!({
        "name": "slow-srv",
        "target": { "kind": "http", "url": format!("http://{addr}/mcp") },
        "timeoutSecs": 5,
        "autoOauth": false
    })
    .to_string();

    let out = common::run_cli(
        home.path(),
        None,
        &["session", "ensure", "--from-stdin", "--json"],
        TEST_ENVS,
        Some(&payload),
    )
    .await;
    srv.abort();

    assert_eq!(out.status.code(), Some(3));
    let log_paths = AppPaths::resolve(Some(home.path().to_path_buf()));
    let log_content = std::fs::read_to_string(log_paths.session_log_file("slow-srv"))
        .expect("startup log must exist even when initial connect fails");
    assert!(log_content.contains("startup phase=bootstrap_received"));
    assert!(log_content.contains("startup phase=upstream_connect"));
    assert!(log_content.contains("startup_failed phase=upstream_connect"));

    let logs_out = common::run_cli(
        home.path(),
        None,
        &["session", "logs", "slow-srv", "--json"],
        TEST_ENVS,
        None,
    )
    .await;
    assert!(logs_out.status.success());
    let log_rows: Value = serde_json::from_slice(&logs_out.stdout).expect("session logs json");
    assert!(
        log_rows
            .as_array()
            .is_some_and(|arr| arr.iter().any(|e| e["message"]
                .as_str()
                .is_some_and(|m| m.contains("startup_failed phase=upstream_connect")))),
        "session logs must surface startup_failed phase: {log_rows}"
    );

    // Part 2: Hung bridge binary that writes a Bearer secret to stderr and never becomes live ->
    // wait_for_bridge_ready returns bridge_timeout with elapsed time and redacted stderr tail.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        use tea_mcp::bridge::client::spawn_bridge_detached_with_bin;
        use tea_mcp::bridge::protocol::BridgeBootstrapFrame;
        use tea_mcp::storage::sessions::SessionTargetSpec;

        let script = home.path().join("hung-bridge.sh");
        let pad = "x".repeat(420);
        let frame_header_val = "test-frame-header-aaaaa";
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nread _line\necho 'prefix {pad} hanging on handshake Bearer super-secret-bridge-tok-999 and {frame_header_val}' >&2\nexec sleep 30\n"
            ),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();

        let paths = AppPaths::resolve(Some(home.path().to_path_buf()));
        let mut headers = std::collections::HashMap::new();
        headers.insert(
            "X-Custom-Key".to_string(),
            RedactedSecret::new(frame_header_val),
        );
        let frame = BridgeBootstrapFrame {
            session_name: "hung-srv".into(),
            instance_id: "inst-hung-123456".into(),
            state_dir: paths.home.clone(),
            target: SessionTargetSpec::Http {
                url: "http://127.0.0.1:9999/mcp".into(),
            },
            headers,
            env: Default::default(),
            profile: None,
            profile_server_url: None,
            credential_provider: None,
            insecure: false,
            timeout_secs: 3,
            proxy_bind: None,
            proxy_bearer_token: None,
            subscriptions: vec![],
            credential_store_choice: None,
            config_fingerprint: None,
        };
        let err =
            spawn_bridge_detached_with_bin(&paths, &frame, Duration::from_secs(3), Some(&script))
                .await
                .expect_err("hung bridge must time out");
        assert_eq!(err.category, "bridge_timeout");
        assert!(err.message.contains("3.0s"), "message={}", err.message);
        assert!(
            err.message.contains("hanging on handshake"),
            "stderr tail must be surfaced: {}",
            err.message
        );
        assert!(
            !err.message.contains("super-secret-bridge-tok-999"),
            "stderr tail must redact Bearer secrets before truncation: {}",
            err.message
        );
        assert!(
            !err.message.contains(frame_header_val),
            "stderr tail must redact frame header secrets before truncation: {}",
            err.message
        );
        assert!(
            err.message.contains("[REDACTED]"),
            "message={}",
            err.message
        );
    }
}

#[allow(dead_code)]
mod common;

use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use chrono::{Duration as ChronoDuration, Utc};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::{RwLock, broadcast};

const SENSITIVE_ENVS: &[&str] = &[
    "TEA_MCP_STORE_PASSPHRASE",
    "TEA_MCP_STORE_KEY_FILE",
    "TEA_MCP_PROXY_BEARER_TOKEN",
    "TEA_MCP_CLIENT_SECRET",
    "TEA_MCP_BEARER_TOKEN",
];

const TEST_ENVS: &[(&str, &str)] = &[
    ("TEA_MCP_CREDENTIAL_STORE", "encrypted-file"),
    ("TEA_MCP_STORE_PASSPHRASE", "exec-provider-test-pass"),
];

fn run_mock_provider_mode() -> ! {
    let mut raw = String::new();
    std::io::stdin().read_to_string(&mut raw).unwrap();
    let req: Value = serde_json::from_str(&raw).expect("valid v1 request");
    let action = req["action"].as_str().unwrap_or("");
    let cfg = &req["spec"]["config"];
    let mode = cfg["mode"].as_str().unwrap_or("normal");

    // Verify sensitive TEA_MCP_* parent secrets are NEVER leaked to exec plugins.
    for key in SENSITIVE_ENVS {
        if std::env::var_os(key).is_some() {
            let err = json!({
                "apiVersion": "tea-mcp.credential/v1",
                "kind": "CredentialResponse",
                "status": { "state": "error", "message": format!("leaked sensitive env var {key}") }
            });
            println!("{err}");
            std::process::exit(1);
        }
    }

    if let Some(log_path) = cfg["logFile"].as_str() {
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_path)
            .unwrap();
        let prev = req["spec"]["previousError"].as_str().unwrap_or("");
        writeln!(f, "{action}:{prev}").unwrap();
    }

    match mode {
        "oversized" => {
            let pad = "x".repeat(300 * 1024);
            println!("{pad}");
            std::process::exit(0);
        }
        "invalid_json" => {
            println!("not-json-at-all");
            std::process::exit(0);
        }
        "ctrl_token" => {
            println!(
                "{}",
                json!({
                    "apiVersion": "tea-mcp.credential/v1",
                    "kind": "CredentialResponse",
                    "status": { "state": "authenticated", "token": "bad\r\nX-Inject: 1" }
                })
            );
            std::process::exit(0);
        }
        "bad_uri" => {
            eprintln!(
                "{}",
                json!({
                    "event": "device_code",
                    "verificationUri": "javascript:alert(1)",
                    "userCode": "EVIL-1234"
                })
            );
            std::process::exit(0);
        }
        "bad_uri_hang" => {
            eprintln!(
                "{}",
                json!({
                    "event": "device_code",
                    "verificationUri": "javascript:alert(1)",
                    "userCode": "HANG-1"
                })
            );
            std::thread::sleep(std::time::Duration::from_secs(30));
            std::process::exit(0);
        }
        "timeout" => {
            std::thread::sleep(std::time::Duration::from_secs(10));
            std::process::exit(0);
        }
        "stateless" => {
            let tok = cfg["token"].as_str().unwrap_or("stateless-tok-999");
            if action == "logout" {
                println!(
                    "{}",
                    json!({
                        "apiVersion": "tea-mcp.credential/v1",
                        "kind": "CredentialResponse",
                        "status": { "state": "logged_out", "removed": true }
                    })
                );
            } else {
                println!(
                    "{}",
                    json!({
                        "apiVersion": "tea-mcp.credential/v1",
                        "kind": "CredentialResponse",
                        "status": {
                            "state": "authenticated",
                            "token": tok,
                            "cacheable": false,
                            "account": "stateless@example.com"
                        }
                    })
                );
            }
            std::process::exit(0);
        }
        "custom_header" => {
            let key = cfg["apiKey"].as_str().unwrap_or("custom-secret-apikey-777");
            println!(
                "{}",
                json!({
                    "apiVersion": "tea-mcp.credential/v1",
                    "kind": "CredentialResponse",
                    "status": {
                        "state": "authenticated",
                        "headers": { "X-API-Key": key },
                        "cacheable": true
                    }
                })
            );
            std::process::exit(0);
        }
        "needs_login_on_get" => {
            if action == "login" {
                let tok = cfg["loginToken"].as_str().unwrap_or("login-only-tok-111");
                println!(
                    "{}",
                    json!({
                        "apiVersion": "tea-mcp.credential/v1",
                        "kind": "CredentialResponse",
                        "status": {
                            "state": "authenticated",
                            "token": tok,
                            "expiresAt": (Utc::now() + ChronoDuration::hours(1)).to_rfc3339(),
                            "cacheable": true
                        }
                    })
                );
            } else if action == "logout" {
                println!(
                    "{}",
                    json!({
                        "apiVersion": "tea-mcp.credential/v1",
                        "kind": "CredentialResponse",
                        "status": { "state": "logged_out", "removed": true }
                    })
                );
            } else {
                println!(
                    "{}",
                    json!({
                        "apiVersion": "tea-mcp.credential/v1",
                        "kind": "CredentialResponse",
                        "status": { "state": "needs_login", "message": "Interactive login required." }
                    })
                );
            }
            std::process::exit(0);
        }
        _ => {
            // Stateful file-driven mock supporting login, expiry refresh, 401 refresh, logout.
            if action == "login" {
                if req["spec"]["progressJsonl"].as_bool() == Some(true) {
                    eprintln!(
                        "{}",
                        json!({
                            "event": "device_code",
                            "verificationUri": "https://auth.example.com/device",
                            "userCode": "MOCK-CODE",
                            "expiresIn": 300
                        })
                    );
                }
                let tok = cfg["loginToken"].as_str().unwrap_or("tok-login-v1-secret");
                let ttl_secs = cfg["loginTtlSecs"].as_i64().unwrap_or(3600);
                println!(
                    "{}",
                    json!({
                        "apiVersion": "tea-mcp.credential/v1",
                        "kind": "CredentialResponse",
                        "status": {
                            "state": "authenticated",
                            "token": tok,
                            "expiresAt": (Utc::now() + ChronoDuration::seconds(ttl_secs)).to_rfc3339(),
                            "cacheable": true,
                            "account": "alice@example.com",
                            "scopes": ["registry:read"]
                        }
                    })
                );
                std::process::exit(0);
            }
            if action == "get" {
                let tok = cfg["refreshToken"]
                    .as_str()
                    .unwrap_or("tok-refreshed-v2-secret");
                println!(
                    "{}",
                    json!({
                        "apiVersion": "tea-mcp.credential/v1",
                        "kind": "CredentialResponse",
                        "status": {
                            "state": "authenticated",
                            "token": tok,
                            "expiresAt": (Utc::now() + ChronoDuration::hours(1)).to_rfc3339(),
                            "cacheable": true,
                            "account": "alice@example.com"
                        }
                    })
                );
                std::process::exit(0);
            }
            if action == "logout" {
                println!(
                    "{}",
                    json!({
                        "apiVersion": "tea-mcp.credential/v1",
                        "kind": "CredentialResponse",
                        "status": { "state": "logged_out", "removed": true }
                    })
                );
                std::process::exit(0);
            }
            println!(
                "{}",
                json!({
                    "apiVersion": "tea-mcp.credential/v1",
                    "kind": "CredentialResponse",
                    "status": { "state": "needs_login" }
                })
            );
            std::process::exit(0);
        }
    }
}

async fn spawn_auth_registry(expected_header: Arc<RwLock<(String, String)>>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://127.0.0.1:{}", addr.port());
    let app = Router::new().route(
        "/v0.1/servers",
        get(move |req: Request| {
            let expected = Arc::clone(&expected_header);
            async move {
                let (hdr_name, hdr_val) = expected.read().await.clone();
                let got = req
                    .headers()
                    .get(hdr_name.as_str())
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if got != hdr_val {
                    return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
                }
                axum::Json(json!({
                    "servers": [{
                        "server": {
                            "name": "local.mock/demo",
                            "title": "Demo MCP",
                            "description": "Demo registry server",
                            "version": "1.0.0",
                            "remotes": [{ "type": "streamable-http", "url": "https://example.com/mcp" }]
                        }
                    }],
                    "metadata": { "count": 1 }
                }))
                .into_response()
            }
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    base_url
}

async fn spawn_auth_mcp(expected_token: Arc<RwLock<String>>) -> (String, Arc<AtomicUsize>) {
    let create_item_calls = Arc::new(AtomicUsize::new(0));
    let server = common::E2eMcpServer {
        modern: true,
        catalog: Arc::new(common::CatalogProbe::default()),
        resource_body: Arc::new(RwLock::new("hello".into())),
        updates: broadcast::channel(8).0,
        create_item_calls: Arc::clone(&create_item_calls),
        subscribed_legacy: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        leak_secret_on_boom: None,
    };
    let service: StreamableHttpService<common::E2eMcpServer, LocalSessionManager> =
        StreamableHttpService::new(
            move || Ok(server.clone()),
            Default::default(),
            StreamableHttpServerConfig::default(),
        );
    let app = Router::new()
        .nest_service("/mcp", service)
        .layer(middleware::from_fn(move |req: Request, next: Next| {
            let expected = Arc::clone(&expected_token);
            async move {
                let want = format!("Bearer {}", expected.read().await);
                let got = req
                    .headers()
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if got != want {
                    return Response::builder()
                        .status(StatusCode::UNAUTHORIZED)
                        .header("www-authenticate", r#"Bearer realm="mcp""#)
                        .body(axum::body::Body::from("unauthorized"))
                        .unwrap();
                }
                next.run(req).await
            }
        }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (
        format!("http://127.0.0.1:{}/mcp", addr.port()),
        create_item_calls,
    )
}

async fn add_mock_provider(
    home: &Path,
    name: &str,
    config: Value,
    get_timeout: Option<&str>,
    login_timeout: Option<&str>,
) {
    let exe = std::env::current_exe().unwrap();
    let exe_str = exe.to_string_lossy().to_string();
    let cfg_str = config.to_string();
    let mut args = vec![
        "auth",
        "provider",
        "add",
        name,
        "--command",
        &exe_str,
        "--env",
        "TEA_MCP_EXEC_MOCK_MODE=1",
        "--config-json",
        &cfg_str,
        "--json",
    ];
    if let Some(t) = get_timeout {
        args.extend(["--get-timeout", t]);
    }
    if let Some(t) = login_timeout {
        args.extend(["--login-timeout", t]);
    }
    let out = common::run_cli(home, None, &args, TEST_ENVS, None).await;
    assert!(
        out.status.success(),
        "provider add `{name}` failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn read_lines(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect()
}

async fn test_provider_crud_login_cache_refresh_401_and_logout() {
    let home = TempDir::new().unwrap();
    let log_file = home.path().join("invocations.log");
    let expected = Arc::new(RwLock::new((
        "authorization".to_string(),
        "Bearer tok-login-v1-secret".to_string(),
    )));
    let base_url = spawn_auth_registry(Arc::clone(&expected)).await;
    let servers_url = format!("{base_url}/v0.1/servers");

    // 1. Register provider & verify list/show/env rejection
    add_mock_provider(
        home.path(),
        "mock-corp",
        json!({
            "mode": "normal",
            "logFile": log_file.to_string_lossy(),
            "loginToken": "tok-login-v1-secret",
            "refreshToken": "tok-refreshed-v2-secret",
            "loginTtlSecs": 3600
        }),
        None,
        None,
    )
    .await;

    let bad_env = common::run_cli(
        home.path(),
        None,
        &[
            "auth",
            "provider",
            "add",
            "bad-env",
            "--command",
            "echo",
            "--env",
            "TEA_MCP_STORE_PASSPHRASE=leak",
        ],
        TEST_ENVS,
        None,
    )
    .await;
    assert_eq!(
        bad_env.status.code(),
        Some(1),
        "must reject sensitive env override"
    );

    let list_out = common::run_cli(
        home.path(),
        None,
        &["auth", "provider", "list", "--json"],
        TEST_ENVS,
        None,
    )
    .await;
    assert!(list_out.status.success());
    let listed: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(listed.as_array().unwrap().len(), 1);
    assert_eq!(listed[0]["name"], "mock-corp");

    let show_out = common::run_cli(
        home.path(),
        None,
        &["auth", "provider", "show", "mock-corp", "--json"],
        TEST_ENVS,
        None,
    )
    .await;
    assert!(show_out.status.success());
    let shown: Value = serde_json::from_slice(&show_out.stdout).unwrap();
    assert_eq!(shown["name"], "mock-corp");

    // 2. Login via mediated --progress-jsonl (emits device_code on stderr, pure JSON on stdout)
    let login_out = common::run_cli(
        home.path(),
        None,
        &[
            "auth",
            "login",
            &servers_url,
            "--grant",
            "exec",
            "--provider",
            "mock-corp",
            "--progress-jsonl",
            "--no-open",
            "--json",
        ],
        TEST_ENVS,
        None,
    )
    .await;
    assert!(
        login_out.status.success(),
        "exec login failed: stderr={}",
        String::from_utf8_lossy(&login_out.stderr)
    );
    let login_json: Value = serde_json::from_slice(&login_out.stdout).unwrap();
    assert_eq!(login_json["grant"], "exec");
    assert_eq!(login_json["provider"], "mock-corp");
    assert_eq!(login_json["account"], "alice@example.com");
    assert_eq!(login_json["storeBackend"], "encrypted-file");
    let stderr_text = String::from_utf8_lossy(&login_out.stderr);
    assert!(stderr_text.contains(r#""event":"device_code""#));
    assert!(stderr_text.contains(r#""userCode":"MOCK-CODE""#));
    assert!(!stderr_text.contains("tok-login-v1-secret"));

    // Verify encrypted vault does NOT store token in plaintext
    let vault_raw = std::fs::read_to_string(home.path().join("credentials.enc")).unwrap();
    assert!(!vault_raw.contains("tok-login-v1-secret"));

    // 3. Bind registry & search twice -> Vault cache hit (zero extra `get` spawns!)
    let reg_add = common::run_cli(
        home.path(),
        None,
        &[
            "registry",
            "add",
            "corp",
            &base_url,
            "--provider",
            "mock-corp",
            "--json",
        ],
        TEST_ENVS,
        None,
    )
    .await;
    assert!(reg_add.status.success());
    let reg_add_json: Value = serde_json::from_slice(&reg_add.stdout).unwrap();
    assert_eq!(reg_add_json["credentialProvider"], "mock-corp");

    for _ in 0..2 {
        let search = common::run_cli(
            home.path(),
            None,
            &["registry", "search", "demo", "--registry", "corp", "--json"],
            TEST_ENVS,
            None,
        )
        .await;
        assert!(
            search.status.success(),
            "registry search failed: {}",
            String::from_utf8_lossy(&search.stderr)
        );
    }
    assert_eq!(
        read_lines(&log_file),
        vec!["login:"],
        "cached vault credential must serve registry searches with zero extra plugin spawns"
    );

    // 4. Server rotates expected token -> HTTP 401 triggers invalidate + single `get` refresh retry!
    *expected.write().await = (
        "authorization".to_string(),
        "Bearer tok-refreshed-v2-secret".to_string(),
    );
    let search_after_401 = common::run_cli(
        home.path(),
        None,
        &["registry", "search", "demo", "--registry", "corp", "--json"],
        TEST_ENVS,
        None,
    )
    .await;
    assert!(
        search_after_401.status.success(),
        "401 refresh retry must succeed: {}",
        String::from_utf8_lossy(&search_after_401.stderr)
    );
    assert_eq!(read_lines(&log_file), vec!["login:", "get:unauthorized"]);

    // Subsequent search hits newly refreshed vault cache without invoking plugin again!
    let search_cached_v2 = common::run_cli(
        home.path(),
        None,
        &["registry", "search", "demo", "--registry", "corp", "--json"],
        TEST_ENVS,
        None,
    )
    .await;
    assert!(search_cached_v2.status.success());
    assert_eq!(read_lines(&log_file), vec!["login:", "get:unauthorized"]);

    // 5. Logout removes vault + profile and invokes plugin `logout`
    let logout_out = common::run_cli(
        home.path(),
        None,
        &["auth", "logout", &servers_url, "--json"],
        TEST_ENVS,
        None,
    )
    .await;
    assert!(logout_out.status.success());
    assert_eq!(
        read_lines(&log_file),
        vec!["login:", "get:unauthorized", "logout:"]
    );

    // 6. clean --all preserves credential-providers.json; clean --providers removes it
    let clean_all = common::run_cli(
        home.path(),
        None,
        &["clean", "--all", "--yes", "--json"],
        TEST_ENVS,
        None,
    )
    .await;
    assert!(clean_all.status.success());
    let clean_all_json: Value = serde_json::from_slice(&clean_all.stdout).unwrap();
    assert_eq!(clean_all_json["removedProviders"], json!([]));
    assert!(home.path().join("credential-providers.json").exists());

    let clean_prov = common::run_cli(
        home.path(),
        None,
        &["clean", "--providers", "--yes", "--json"],
        TEST_ENVS,
        None,
    )
    .await;
    assert!(clean_prov.status.success());
    let clean_prov_json: Value = serde_json::from_slice(&clean_prov.stdout).unwrap();
    assert_eq!(clean_prov_json["removedProviders"], json!(["mock-corp"]));
}

async fn test_expiry_refresh_stateless_headless_and_custom_headers() {
    // A. Proactive expiry refresh (login token expires in 10s, inside 60s leeway)
    let home = TempDir::new().unwrap();
    let log_file = home.path().join("exp.log");
    let expected = Arc::new(RwLock::new((
        "authorization".to_string(),
        "Bearer tok-refreshed-exp".to_string(),
    )));
    let base_url = spawn_auth_registry(Arc::clone(&expected)).await;
    let servers_url = format!("{base_url}/v0.1/servers");

    add_mock_provider(
        home.path(),
        "exp-prov",
        json!({
            "mode": "normal",
            "logFile": log_file.to_string_lossy(),
            "loginToken": "tok-expiring-soon",
            "refreshToken": "tok-refreshed-exp",
            "loginTtlSecs": 10
        }),
        None,
        None,
    )
    .await;

    let login = common::run_cli(
        home.path(),
        None,
        &[
            "auth",
            "login",
            &servers_url,
            "--grant",
            "exec",
            "--provider",
            "exp-prov",
            "--progress-jsonl",
            "--no-open",
            "--json",
        ],
        TEST_ENVS,
        None,
    )
    .await;
    assert!(login.status.success());

    let search = common::run_cli(
        home.path(),
        None,
        &[
            "registry",
            "search",
            "demo",
            "--registry",
            &base_url,
            "--json",
        ],
        TEST_ENVS,
        None,
    )
    .await;
    assert!(
        search.status.success(),
        "proactive expiry refresh failed: {}",
        String::from_utf8_lossy(&search.stderr)
    );
    assert_eq!(read_lines(&log_file), vec!["login:", "get:expired"]);

    // B. Stateless `cacheable: false` works even when OS Keychain is unavailable (headless host!)
    let headless_home = TempDir::new().unwrap();
    let headless_log = headless_home.path().join("stateless.log");
    let expected_s = Arc::new(RwLock::new((
        "authorization".to_string(),
        "Bearer stateless-tok-999".to_string(),
    )));
    let stateless_url = spawn_auth_registry(Arc::clone(&expected_s)).await;
    let stateless_servers = format!("{stateless_url}/v0.1/servers");
    let headless_envs: &[(&str, &str)] = &[("TEA_MCP_FORCE_KEYCHAIN_UNAVAILABLE", "1")];

    let exe = std::env::current_exe().unwrap();
    let exe_str = exe.to_string_lossy().to_string();
    let cfg_str = json!({
        "mode": "stateless",
        "logFile": headless_log.to_string_lossy(),
        "token": "stateless-tok-999"
    })
    .to_string();
    let add_out = common::run_cli(
        headless_home.path(),
        None,
        &[
            "auth",
            "provider",
            "add",
            "kubectl-like",
            "--command",
            &exe_str,
            "--env",
            "TEA_MCP_EXEC_MOCK_MODE=1",
            "--config-json",
            &cfg_str,
            "--json",
        ],
        headless_envs,
        None,
    )
    .await;
    assert!(add_out.status.success());

    let reg_add = common::run_cli(
        headless_home.path(),
        None,
        &[
            "registry",
            "add",
            "headless",
            &stateless_url,
            "--provider",
            "kubectl-like",
            "--json",
        ],
        headless_envs,
        None,
    )
    .await;
    assert!(reg_add.status.success());

    let search_hl = common::run_cli(
        headless_home.path(),
        None,
        &[
            "registry",
            "search",
            "demo",
            "--registry",
            "headless",
            "--json",
        ],
        headless_envs,
        None,
    )
    .await;
    assert!(
        search_hl.status.success(),
        "stateless exec provider must work on headless host without keychain: {}",
        String::from_utf8_lossy(&search_hl.stderr)
    );
    assert!(!headless_home.path().join("keychain-vault.enc").exists());
    assert!(!headless_home.path().join("credentials.enc").exists());

    // Stateless login + logout also works cleanly without keychain!
    let sl_login = common::run_cli(
        headless_home.path(),
        None,
        &[
            "auth",
            "login",
            &stateless_servers,
            "--grant",
            "exec",
            "--provider",
            "kubectl-like",
            "--progress-jsonl",
            "--no-open",
            "--json",
        ],
        headless_envs,
        None,
    )
    .await;
    assert!(sl_login.status.success());
    let sl_json: Value = serde_json::from_slice(&sl_login.stdout).unwrap();
    assert_eq!(sl_json["storeBackend"], "exec:kubectl-like");

    let sl_logout = common::run_cli(
        headless_home.path(),
        None,
        &["auth", "logout", &stateless_servers, "--json"],
        headless_envs,
        None,
    )
    .await;
    assert!(
        sl_logout.status.success(),
        "stateless logout must succeed without keychain: {}",
        String::from_utf8_lossy(&sl_logout.stderr)
    );

    // C. Custom headers (`X-API-Key`)
    let expected_hdr = Arc::new(RwLock::new((
        "x-api-key".to_string(),
        "custom-secret-apikey-777".to_string(),
    )));
    let hdr_url = spawn_auth_registry(Arc::clone(&expected_hdr)).await;
    add_mock_provider(
        home.path(),
        "apikey-prov",
        json!({ "mode": "custom_header", "apiKey": "custom-secret-apikey-777" }),
        None,
        None,
    )
    .await;
    let add_hdr_reg = common::run_cli(
        home.path(),
        None,
        &[
            "registry",
            "add",
            "hdr",
            &hdr_url,
            "--provider",
            "apikey-prov",
            "--json",
        ],
        TEST_ENVS,
        None,
    )
    .await;
    assert!(add_hdr_reg.status.success());
    let hdr_search = common::run_cli(
        home.path(),
        None,
        &["registry", "search", "demo", "--registry", "hdr", "--json"],
        TEST_ENVS,
        None,
    )
    .await;
    assert!(
        hdr_search.status.success(),
        "custom header auth failed: {}",
        String::from_utf8_lossy(&hdr_search.stderr)
    );
}

async fn test_security_rejections_and_bridge_non_replay() {
    let home = TempDir::new().unwrap();
    let target = "https://secure.example.com/v0.1/servers";

    for (name, mode, expected_exit) in [
        ("oversized", "oversized", 4),
        ("badjson", "invalid_json", 4),
        ("ctrltok", "ctrl_token", 4),
        ("baduri", "bad_uri", 4),
    ] {
        add_mock_provider(home.path(), name, json!({ "mode": mode }), None, None).await;
        let out = common::run_cli(
            home.path(),
            None,
            &[
                "auth",
                "login",
                target,
                "--grant",
                "exec",
                "--provider",
                name,
                "--progress-jsonl",
                "--no-open",
                "--json",
            ],
            TEST_ENVS,
            None,
        )
        .await;
        assert_eq!(
            out.status.code(),
            Some(expected_exit),
            "mode `{mode}` expected exit {expected_exit}, got {:?}; stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Malicious plugin emitting disallowed progress URI and hanging must be killed immediately (exit 4, NOT 30s/300s timeout!)
    add_mock_provider(
        home.path(),
        "bad-uri-hang",
        json!({ "mode": "bad_uri_hang" }),
        Some("30"),
        Some("30"),
    )
    .await;
    let started = std::time::Instant::now();
    let bad_hang_out = common::run_cli(
        home.path(),
        None,
        &[
            "auth",
            "login",
            "https://corp.example.com/v0.1/servers",
            "--grant",
            "exec",
            "--provider",
            "bad-uri-hang",
            "--progress-jsonl",
            "--no-open",
            "--json",
        ],
        TEST_ENVS,
        None,
    )
    .await;
    assert_eq!(
        bad_hang_out.status.code(),
        Some(4),
        "disallowed progress URL on hanging plugin must fail fast with exit 4, stderr={}",
        String::from_utf8_lossy(&bad_hang_out.stderr)
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "hanging plugin with disallowed progress URL was not killed promptly: {:?}",
        started.elapsed()
    );

    // Explicit `credentialProvider` must take precedence over origin-root static Bearer without contradictory provenance
    let explicit_expected = Arc::new(RwLock::new((
        "authorization".to_string(),
        "Bearer explicit-exec-over-bearer".to_string(),
    )));
    let explicit_reg_url = spawn_auth_registry(Arc::clone(&explicit_expected)).await;
    let bearer_login = common::run_cli(
        home.path(),
        None,
        &[
            "auth",
            "login",
            &explicit_reg_url,
            "--grant",
            "bearer",
            "--token-stdin",
            "--json",
        ],
        TEST_ENVS,
        Some("stale-origin-bearer-token"),
    )
    .await;
    assert!(bearer_login.status.success());
    add_mock_provider(
        home.path(),
        "explicit-stateless",
        json!({ "mode": "stateless", "token": "explicit-exec-over-bearer" }),
        None,
        None,
    )
    .await;
    let exp_reg_add = common::run_cli(
        home.path(),
        None,
        &[
            "registry",
            "add",
            "exp-reg",
            &explicit_reg_url,
            "--provider",
            "explicit-stateless",
            "--json",
        ],
        TEST_ENVS,
        None,
    )
    .await;
    assert!(exp_reg_add.status.success());
    let exp_reg_search = common::run_cli(
        home.path(),
        None,
        &[
            "registry",
            "search",
            "demo",
            "--registry",
            "exp-reg",
            "--json",
        ],
        TEST_ENVS,
        None,
    )
    .await;
    assert!(
        exp_reg_search.status.success(),
        "explicit registry provider must override origin-root Bearer: {}",
        String::from_utf8_lossy(&exp_reg_search.stderr)
    );

    let explicit_mcp_tok = Arc::new(RwLock::new("explicit-exec-over-bearer".to_string()));
    let (explicit_mcp_url, _) = spawn_auth_mcp(Arc::clone(&explicit_mcp_tok)).await;
    let explicit_mcp_origin = url::Url::parse(&explicit_mcp_url)
        .unwrap()
        .origin()
        .ascii_serialization();
    let mcp_bearer_login = common::run_cli(
        home.path(),
        None,
        &[
            "auth",
            "login",
            &explicit_mcp_origin,
            "--grant",
            "bearer",
            "--token-stdin",
            "--json",
        ],
        TEST_ENVS,
        Some("stale-origin-bearer-token"),
    )
    .await;
    assert!(mcp_bearer_login.status.success());
    let explicit_ensure_payload = json!({
        "name": "explicit-over-bearer",
        "target": { "kind": "http", "url": explicit_mcp_url },
        "credentialProvider": "explicit-stateless"
    })
    .to_string();
    let explicit_ensured = common::run_cli(
        home.path(),
        None,
        &["session", "ensure", "--from-stdin", "--json"],
        TEST_ENVS,
        Some(&explicit_ensure_payload),
    )
    .await;
    assert!(
        explicit_ensured.status.success(),
        "explicit session credentialProvider must override origin-root Bearer: {}",
        String::from_utf8_lossy(&explicit_ensured.stderr)
    );
    let explicit_ensured_json: Value = serde_json::from_slice(&explicit_ensured.stdout).unwrap();
    assert_eq!(explicit_ensured_json["authGrant"], "exec");
    assert_eq!(explicit_ensured_json["authProvider"], "explicit-stateless");
    assert_eq!(explicit_ensured_json["authOriginFallback"], false);
    common::cleanup_sessions(home.path(), TEST_ENVS).await;

    // Timeout enforcement on `get` (1s timeout kills hung provider -> exit 3)
    add_mock_provider(
        home.path(),
        "slow",
        json!({ "mode": "timeout" }),
        Some("1"),
        None,
    )
    .await;
    let slow_reg_add = common::run_cli(
        home.path(),
        None,
        &[
            "registry",
            "add",
            "slow-reg",
            "http://127.0.0.1:9",
            "--provider",
            "slow",
            "--json",
        ],
        TEST_ENVS,
        None,
    )
    .await;
    assert!(slow_reg_add.status.success());
    let slow_search = common::run_cli(
        home.path(),
        None,
        &[
            "registry",
            "search",
            "x",
            "--registry",
            "slow-reg",
            "--json",
        ],
        TEST_ENVS,
        None,
    )
    .await;
    assert_eq!(
        slow_search.status.code(),
        Some(3),
        "timed out exec provider must return exit 3, stderr={}",
        String::from_utf8_lossy(&slow_search.stderr)
    );

    // Bridge ExecAuthHttpClient: connects with exec token, never replays non-idempotent tools/call on 401!
    let expected_tok = Arc::new(RwLock::new("bridge-exec-tok-v1".to_string()));
    let (mcp_url, create_calls) = spawn_auth_mcp(Arc::clone(&expected_tok)).await;
    add_mock_provider(
        home.path(),
        "bridge-prov",
        json!({
            "mode": "needs_login_on_get",
            "loginToken": "bridge-exec-tok-v1"
        }),
        None,
        None,
    )
    .await;

    let login = common::run_cli(
        home.path(),
        None,
        &[
            "auth",
            "login",
            &mcp_url,
            "--grant",
            "exec",
            "--provider",
            "bridge-prov",
            "--progress-jsonl",
            "--no-open",
            "--json",
        ],
        TEST_ENVS,
        None,
    )
    .await;
    assert!(login.status.success());

    let ensure_payload = json!({
        "name": "exec-mcp",
        "target": { "kind": "http", "url": mcp_url }
    })
    .to_string();
    let ensured = common::run_cli(
        home.path(),
        None,
        &["session", "ensure", "--from-stdin", "--json"],
        TEST_ENVS,
        Some(&ensure_payload),
    )
    .await;
    assert!(
        ensured.status.success(),
        "exec bridge ensure failed: {}",
        String::from_utf8_lossy(&ensured.stderr)
    );
    let ensured_json: Value = serde_json::from_slice(&ensured.stdout).unwrap();
    assert_eq!(ensured_json["authGrant"], "exec");
    assert_eq!(ensured_json["authProvider"], "bridge-prov");

    // First tool call succeeds
    let call_ok = common::run_cli(
        home.path(),
        None,
        &[
            "tool",
            "call",
            "-s",
            "exec-mcp",
            "create-item",
            "name:=first",
            "--json",
        ],
        TEST_ENVS,
        None,
    )
    .await;
    assert!(call_ok.status.success());
    assert_eq!(create_calls.load(Ordering::SeqCst), 1);

    // Server revokes token -> HTTP 401 during non-idempotent tools/call must fail WITHOUT replay and invalidate cache!
    *expected_tok.write().await = "revoked-by-server".to_string();
    let call_401 = common::run_cli(
        home.path(),
        None,
        &[
            "tool",
            "call",
            "-s",
            "exec-mcp",
            "create-item",
            "name:=second",
            "--json",
        ],
        TEST_ENVS,
        None,
    )
    .await;
    assert_eq!(
        call_401.status.code(),
        Some(4),
        "revoked exec token must return exit 4, stderr={}",
        String::from_utf8_lossy(&call_401.stderr)
    );
    // Server middleware rejected before handler -> create_calls must still be 1 (zero replay).
    assert_eq!(create_calls.load(Ordering::SeqCst), 1);

    // After closing bridge, next `session ensure` sees invalidated vault -> plugin `get` returns `needs_login` -> exit 4 `needs_auth`!
    common::cleanup_sessions(home.path(), TEST_ENVS).await;
    let re_ensure = common::run_cli(
        home.path(),
        None,
        &["session", "ensure", "--from-stdin", "--json"],
        TEST_ENVS,
        Some(&ensure_payload),
    )
    .await;
    assert_eq!(re_ensure.status.code(), Some(4));
    let re_err: Value = serde_json::from_slice(&re_ensure.stderr).unwrap();
    assert_eq!(re_err["error"]["category"], "needs_auth");
    assert!(
        re_err["error"]["hint"]
            .as_str()
            .unwrap_or("")
            .contains("--grant exec --provider bridge-prov")
    );
}

#[tokio::main]
async fn main() {
    if std::env::var("TEA_MCP_EXEC_MOCK_MODE").as_deref() == Ok("1") {
        run_mock_provider_mode();
    }
    test_provider_crud_login_cache_refresh_401_and_logout().await;
    test_expiry_refresh_stateless_headless_and_custom_headers().await;
    test_security_rejections_and_bridge_non_replay().await;
}

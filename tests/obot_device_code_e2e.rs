#[allow(dead_code)]
mod common;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::extract::{Path as AxumPath, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use chrono::{Duration as ChronoDuration, Utc};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::{RwLock, broadcast};

const TEST_ENVS: &[(&str, &str)] = &[
    ("TEA_MCP_CREDENTIAL_STORE", "encrypted-file"),
    ("TEA_MCP_STORE_PASSPHRASE", "obot-e2e-passphrase"),
];

fn obot_plugin_binary() -> PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        let tea_mcp_bin = Path::new(env!("CARGO_BIN_EXE_tea-mcp"));
        let candidate = tea_mcp_bin
            .parent()
            .expect("binary parent dir")
            .join(format!("tea-mcp-cred-obot{}", std::env::consts::EXE_SUFFIX));
        if !candidate.exists() {
            let status = std::process::Command::new("cargo")
                .args(["build", "-p", "tea-mcp-cred-obot"])
                .status()
                .expect("build tea-mcp-cred-obot");
            assert!(status.success(), "cargo build -p tea-mcp-cred-obot failed");
        }
        assert!(
            candidate.exists(),
            "expected compiled plugin binary at {}",
            candidate.display()
        );
        candidate
    })
    .clone()
}

#[derive(Clone, Debug)]
struct IssuedApiKey {
    can_access_api: bool,
    mcp_server_ids: Vec<String>,
    revoked: bool,
}

#[derive(Clone, Debug)]
struct PendingDeviceRequest {
    device_code: String,
    scopes: Value,
    token: Option<String>,
    expires_at: Option<String>,
}

#[derive(Clone)]
struct MockObotState {
    base_url: String,
    token_requests: Arc<RwLock<HashMap<String, PendingDeviceRequest>>>,
    issued_keys: Arc<RwLock<HashMap<String, IssuedApiKey>>>,
    oauth_vmcp_tokens: Arc<RwLock<Vec<String>>>,
    token_request_count: Arc<AtomicUsize>,
    next_seq: Arc<AtomicUsize>,
}

impl MockObotState {
    async fn approve_device_code(&self, code: &str) -> String {
        let mut reqs = self.token_requests.write().await;
        let (req_id, scopes) = reqs
            .iter()
            .find(|(_, r)| r.device_code == code)
            .map(|(id, r)| (id.clone(), r.scopes.clone()))
            .expect("pending device code not found");
        let seq = self.next_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let token = format!("ok1-user1-key{seq}-secretval{seq}");
        let can_access_api = scopes["canAccessAPI"].as_bool().unwrap_or(false);
        let mcp_server_ids: Vec<String> = scopes["mcpServerIds"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(ToString::to_string))
                    .collect()
            })
            .unwrap_or_default();
        self.issued_keys.write().await.insert(
            token.clone(),
            IssuedApiKey {
                can_access_api,
                mcp_server_ids,
                revoked: false,
            },
        );
        if let Some(entry) = reqs.get_mut(&req_id) {
            entry.token = Some(token.clone());
            entry.expires_at = Some((Utc::now() + ChronoDuration::hours(2)).to_rfc3339());
        }
        token
    }

    async fn revoke_token(&self, token: &str) {
        if let Some(key) = self.issued_keys.write().await.get_mut(token) {
            key.revoked = true;
        }
    }
}

fn make_mcp_service(
    create_calls: Arc<AtomicUsize>,
) -> StreamableHttpService<common::E2eMcpServer, LocalSessionManager> {
    let server = common::E2eMcpServer {
        modern: true,
        catalog: Arc::new(common::CatalogProbe::default()),
        resource_body: Arc::new(RwLock::new("obot-vmcp-body".into())),
        updates: broadcast::channel(8).0,
        create_item_calls: create_calls,
        subscribed_legacy: Arc::new(AtomicBool::new(false)),
        leak_secret_on_boom: None,
    };
    StreamableHttpService::new(
        move || Ok(server.clone()),
        Default::default(),
        StreamableHttpServerConfig::default(),
    )
}

async fn spawn_mock_obot() -> (MockObotState, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://127.0.0.1:{}", addr.port());
    let state = MockObotState {
        base_url: base_url.clone(),
        token_requests: Arc::new(RwLock::new(HashMap::new())),
        issued_keys: Arc::new(RwLock::new(HashMap::new())),
        oauth_vmcp_tokens: Arc::new(RwLock::new(Vec::new())),
        token_request_count: Arc::new(AtomicUsize::new(0)),
        next_seq: Arc::new(AtomicUsize::new(0)),
    };

    let github_calls = Arc::new(AtomicUsize::new(0));
    let jira_calls = Arc::new(AtomicUsize::new(0));
    let github_svc = make_mcp_service(Arc::clone(&github_calls));
    let jira_svc = make_mcp_service(Arc::clone(&jira_calls));

    let st_gh = state.clone();
    let github_router = Router::new()
        .nest_service("/mcp-connect/vmcp1github", github_svc)
        .layer(middleware::from_fn(move |req: Request, next: Next| {
            let st = st_gh.clone();
            async move {
                let tok = req
                    .headers()
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.strip_prefix("Bearer "))
                    .unwrap_or("");
                let ok_oauth = st.oauth_vmcp_tokens.read().await.iter().any(|t| t == tok);
                let ok_api = st
                    .issued_keys
                    .read()
                    .await
                    .get(tok)
                    .is_some_and(|k| !k.revoked && k.mcp_server_ids.iter().any(|id| id == "vmcp1github" || id == "*"));
                if !ok_oauth && !ok_api {
                    return Response::builder()
                        .status(StatusCode::UNAUTHORIZED)
                        .header(
                            header::WWW_AUTHENTICATE,
                            format!(
                                r#"Bearer realm="vMCP", resource_metadata="{}/.well-known/oauth-protected-resource/mcp-connect/vmcp1github""#,
                                st.base_url
                            ),
                        )
                        .body(axum::body::Body::from("unauthorized"))
                        .unwrap();
                }
                next.run(req).await
            }
        }));

    let st_jira = state.clone();
    let jira_router = Router::new()
        .nest_service("/mcp-connect/vmcp1jira", jira_svc)
        .layer(middleware::from_fn(move |req: Request, next: Next| {
            let st = st_jira.clone();
            async move {
                let tok = req
                    .headers()
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.strip_prefix("Bearer "))
                    .unwrap_or("");
                let ok_api = st.issued_keys.read().await.get(tok).is_some_and(|k| {
                    !k.revoked
                        && k.mcp_server_ids
                            .iter()
                            .any(|id| id == "vmcp1jira" || id == "*")
                });
                if !ok_api {
                    return Response::builder()
                        .status(StatusCode::UNAUTHORIZED)
                        .header(header::WWW_AUTHENTICATE, r#"Bearer realm="vMCP""#)
                        .body(axum::body::Body::from("unauthorized"))
                        .unwrap();
                }
                next.run(req).await
            }
        }));

    let api_router = Router::new()
        .route(
            "/api/auth-providers",
            get(|| async {
                Json(json!({
                    "items": [{
                        "id": "github-auth-provider",
                        "name": "GitHub",
                        "namespace": "default",
                        "configured": true
                    }]
                }))
            }),
        )
        .route(
            "/api/token-request",
            post(|State(st): State<MockObotState>, Json(body): Json<Value>| async move {
                let seq = st.token_request_count.fetch_add(1, Ordering::SeqCst) + 1;
                let id = format!("tr-{seq}");
                let code = format!("OBOT-{seq:04}");
                st.token_requests.write().await.insert(
                    id.clone(),
                    PendingDeviceRequest {
                        device_code: code.clone(),
                        scopes: body["scopes"].clone(),
                        token: None,
                        expires_at: None,
                    },
                );
                Json(json!({
                    "id": id,
                    "token-path": format!("{}/oauth2/start?rd=%2Fauth%2Fdevice-code&obot-auth-provider=default%2Fgithub-auth-provider", st.base_url),
                    "device-code": code
                }))
            }),
        )
        .route(
            "/api/token-request/{id}",
            get(|State(st): State<MockObotState>, AxumPath(id): AxumPath<String>| async move {
                let reqs = st.token_requests.read().await;
                let Some(entry) = reqs.get(&id) else {
                    return (StatusCode::NOT_FOUND, Json(json!({ "error": "not found" }))).into_response();
                };
                Json(json!({
                    "token": entry.token.clone().unwrap_or_default(),
                    "expiresAt": entry.expires_at.clone().unwrap_or_default()
                }))
                .into_response()
            }),
        )
        .route(
            "/api/api-keys/auth",
            post(|State(st): State<MockObotState>, req: Request| async move {
                let tok = req
                    .headers()
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.strip_prefix("Bearer "))
                    .unwrap_or("");
                let keys = st.issued_keys.read().await;
                let Some(k) = keys.get(tok).filter(|k| !k.revoked) else {
                    return Json(json!({ "allowed": false, "reason": "invalid or expired API key" }))
                        .into_response();
                };
                Json(json!({
                    "allowed": true,
                    "scopes": {
                        "canAccessAPI": k.can_access_api,
                        "mcpServerIds": k.mcp_server_ids,
                    },
                    "email": "dev@obot.example.com",
                    "preferredUsername": "dev"
                }))
                .into_response()
            }),
        )
        .route(
            "/api/me",
            get(|State(st): State<MockObotState>, req: Request| async move {
                let tok = req
                    .headers()
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.strip_prefix("Bearer "))
                    .unwrap_or("");
                let valid = st
                    .issued_keys
                    .read()
                    .await
                    .get(tok)
                    .is_some_and(|k| !k.revoked);
                if !valid {
                    return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
                }
                Json(json!({ "email": "dev@obot.example.com", "username": "dev" })).into_response()
            }),
        )
        .route(
            "/v0.1/servers",
            get(|State(st): State<MockObotState>, req: Request| async move {
                let tok = req
                    .headers()
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.strip_prefix("Bearer "))
                    .unwrap_or("");
                let ok = st
                    .issued_keys
                    .read()
                    .await
                    .get(tok)
                    .is_some_and(|k| !k.revoked && k.can_access_api);
                if !ok {
                    return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
                }
                Json(json!({
                    "servers": [
                        {
                            "server": {
                                "name": "local.obot/vmcp1github",
                                "title": "GitHub",
                                "description": "GitHub vMCP with independent OAuth",
                                "version": "latest",
                                "remotes": [{ "type": "streamable-http", "url": format!("{}/mcp-connect/vmcp1github", st.base_url) }]
                            }
                        },
                        {
                            "server": {
                                "name": "local.obot/vmcp1jira",
                                "title": "Jira",
                                "description": "Jira vMCP with independent Exec auth",
                                "version": "latest",
                                "remotes": [{ "type": "streamable-http", "url": format!("{}/mcp-connect/vmcp1jira", st.base_url) }]
                            }
                        }
                    ],
                    "metadata": { "count": 2 }
                }))
                .into_response()
            }),
        )
        .route(
            "/oauth/token",
            post(|State(st): State<MockObotState>| async move {
                let tok = "vmcp-oauth-independent-tok-777".to_string();
                st.oauth_vmcp_tokens.write().await.push(tok.clone());
                Json(json!({
                    "access_token": tok,
                    "token_type": "Bearer",
                    "expires_in": 3600
                }))
            }),
        )
        .with_state(state.clone());

    let app = api_router.merge(github_router).merge(jira_router);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (state, github_calls, jira_calls)
}

async fn run_device_code_login_and_approve(
    home: &Path,
    target_url: &str,
    obot: &MockObotState,
) -> (Value, String, String) {
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_tea-mcp"))
        .args([
            "auth",
            "login",
            target_url,
            "--grant",
            "exec",
            "--provider",
            "obot",
            "--progress-jsonl",
            "--no-open",
            "--json",
        ])
        .env("TEA_MCP_HOME", home)
        .env_remove("CI")
        .env("TEA_MCP_CREDENTIAL_STORE", "encrypted-file")
        .env("TEA_MCP_STORE_PASSPHRASE", "obot-e2e-passphrase")
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tea-mcp auth login");

    let stderr = child.stderr.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let obot_clone = obot.clone();

    let approve_task = tokio::spawn(async move {
        let mut reader = BufReader::new(stderr).lines();
        let mut emitted_code = None;
        let mut issued_token = None;
        let mut all_stderr = Vec::new();
        while let Ok(Some(line)) = reader.next_line().await {
            all_stderr.push(line.clone());
            if emitted_code.is_none()
                && let Ok(v) = serde_json::from_str::<Value>(line.trim())
                && v["event"] == "device_code"
            {
                let code = v["userCode"].as_str().unwrap().to_string();
                let uri = v["verificationUri"].as_str().unwrap();
                assert!(
                    uri.contains("/oauth2/start"),
                    "unexpected verificationUri: {uri}"
                );
                emitted_code = Some(code.clone());
                issued_token = Some(obot_clone.approve_device_code(&code).await);
            }
        }
        (emitted_code, issued_token, all_stderr.join("\n"))
    });

    let mut stdout_reader = BufReader::new(stdout);
    let mut stdout_buf = String::new();
    tokio::io::AsyncReadExt::read_to_string(&mut stdout_reader, &mut stdout_buf)
        .await
        .unwrap();
    let status = tokio::time::timeout(Duration::from_secs(15), child.wait())
        .await
        .expect("login timeout")
        .unwrap();
    let (code, token, stderr_joined) = approve_task.await.unwrap();
    assert!(
        status.success(),
        "device-code login failed ({status}): stderr={stderr_joined}"
    );
    let token = token.expect("mock obot must have issued token after device_code event");
    assert!(
        !stderr_joined.contains(&token),
        "token leaked in stderr: {stderr_joined}"
    );
    let parsed: Value = serde_json::from_str(stdout_buf.trim()).expect("pure json stdout");
    (parsed, code.unwrap(), token)
}

#[tokio::test]
async fn obot_device_code_private_registry_and_independent_vmcp_authorizations_e2e() {
    let (obot, github_calls, jira_calls) = spawn_mock_obot().await;
    let home = TempDir::new().unwrap();
    let plugin_bin = obot_plugin_binary();
    let plugin_str = plugin_bin.to_string_lossy().to_string();
    let registry_servers_url = format!("{}/v0.1/servers", obot.base_url);
    let github_vmcp_url = format!("{}/mcp-connect/vmcp1github", obot.base_url);
    let jira_vmcp_url = format!("{}/mcp-connect/vmcp1jira", obot.base_url);

    // 1. Register standalone `tea-mcp-cred-obot` provider and bind private Obot Registry
    let add_prov = common::run_cli(
        home.path(),
        None,
        &[
            "auth",
            "provider",
            "add",
            "obot",
            "--command",
            &plugin_str,
            "--config-json",
            r#"{"pollIntervalMs":50}"#,
            "--json",
        ],
        TEST_ENVS,
        None,
    )
    .await;
    assert!(
        add_prov.status.success(),
        "provider add failed: {}",
        String::from_utf8_lossy(&add_prov.stderr)
    );

    let add_reg = common::run_cli(
        home.path(),
        None,
        &[
            "registry",
            "add",
            "obot",
            &obot.base_url,
            "--provider",
            "obot",
            "--json",
        ],
        TEST_ENVS,
        None,
    )
    .await;
    assert!(add_reg.status.success());

    // 2. Unauthenticated `registry search` returns fail-closed `needs_auth` (exit 4) with exec hint
    let unauth_search = common::run_cli(
        home.path(),
        None,
        &[
            "registry",
            "search",
            "github",
            "--registry",
            "obot",
            "--json",
        ],
        TEST_ENVS,
        None,
    )
    .await;
    assert_eq!(unauth_search.status.code(), Some(4));
    let unauth_err: Value = serde_json::from_slice(&unauth_search.stderr).unwrap();
    assert_eq!(unauth_err["error"]["category"], "needs_auth");
    assert!(
        unauth_err["error"]["hint"]
            .as_str()
            .unwrap_or("")
            .contains("--grant exec --provider obot")
    );

    // 3. Interactive device-code login for Registry -> least-privilege `canAccessAPI: true, mcpServerIds: []`
    let (reg_login_json, _reg_code, reg_token) =
        run_device_code_login_and_approve(home.path(), &registry_servers_url, &obot).await;
    assert_eq!(reg_login_json["grant"], "exec");
    assert_eq!(reg_login_json["provider"], "obot");
    assert_eq!(reg_login_json["account"], "dev@obot.example.com");
    assert_eq!(reg_login_json["scopes"], json!(["api"]));
    let reg_key = obot
        .issued_keys
        .read()
        .await
        .get(&reg_token)
        .cloned()
        .unwrap();
    assert!(reg_key.can_access_api);
    assert!(reg_key.mcp_server_ids.is_empty());

    // Registry discovery succeeds using Vault cache (no second token-request!)
    let search_ok = common::run_cli(
        home.path(),
        None,
        &[
            "registry",
            "search",
            "github",
            "--registry",
            "obot",
            "--json",
        ],
        TEST_ENVS,
        None,
    )
    .await;
    assert!(
        search_ok.status.success(),
        "registry search failed: {}",
        String::from_utf8_lossy(&search_ok.stderr)
    );
    let found: Value = serde_json::from_slice(&search_ok.stdout).unwrap();
    let servers = found["servers"].as_array().unwrap();
    assert!(!servers.is_empty());
    assert_eq!(servers[0]["title"], "GitHub");
    assert_eq!(obot.token_request_count.load(Ordering::SeqCst), 1);

    // 4. Independent vMCP Authorization (GitHub vMCP uses OAuth 2.1, NOT Registry's exec token!)
    let gh_ensure_payload = json!({
        "name": "obot-github",
        "target": { "kind": "http", "url": github_vmcp_url }
    })
    .to_string();
    let gh_unauth = common::run_cli(
        home.path(),
        None,
        &["session", "ensure", "--from-stdin", "--json"],
        TEST_ENVS,
        Some(&gh_ensure_payload),
    )
    .await;
    assert_eq!(
        gh_unauth.status.code(),
        Some(4),
        "vMCP must NOT inherit Registry exec token"
    );
    let gh_err: Value = serde_json::from_slice(&gh_unauth.stderr).unwrap();
    assert_eq!(gh_err["error"]["category"], "needs_auth");

    // Authenticate GitHub vMCP via independent OAuth 2.1
    let token_ep = format!("{}/oauth/token", obot.base_url);
    let gh_oauth_login = common::run_cli(
        home.path(),
        None,
        &[
            "auth",
            "login",
            &github_vmcp_url,
            "--grant",
            "client-credentials",
            "--client-id",
            "vmcp-client",
            "--client-secret-stdin",
            "--token-endpoint",
            &token_ep,
            "--json",
        ],
        TEST_ENVS,
        Some("vmcp-oauth-secret"),
    )
    .await;
    assert!(
        gh_oauth_login.status.success(),
        "vMCP OAuth login failed: {}",
        String::from_utf8_lossy(&gh_oauth_login.stderr)
    );

    let gh_ensured = common::run_cli(
        home.path(),
        None,
        &["session", "ensure", "--from-stdin", "--json"],
        TEST_ENVS,
        Some(&gh_ensure_payload),
    )
    .await;
    assert!(
        gh_ensured.status.success(),
        "vMCP ensure with OAuth failed: {}",
        String::from_utf8_lossy(&gh_ensured.stderr)
    );
    let gh_ensured_json: Value = serde_json::from_slice(&gh_ensured.stdout).unwrap();
    assert_eq!(gh_ensured_json["authGrant"], "client-credentials");
    assert!(gh_ensured_json["authProvider"].is_null());

    // Logout Registry -> Registry becomes needs_auth, while GitHub vMCP STILL works!
    let reg_logout = common::run_cli(
        home.path(),
        None,
        &["auth", "logout", &registry_servers_url, "--json"],
        TEST_ENVS,
        None,
    )
    .await;
    assert!(reg_logout.status.success());

    let reg_after_logout = common::run_cli(
        home.path(),
        None,
        &[
            "registry",
            "search",
            "github",
            "--registry",
            "obot",
            "--json",
        ],
        TEST_ENVS,
        None,
    )
    .await;
    assert_eq!(reg_after_logout.status.code(), Some(4));

    let gh_call_still_ok = common::run_cli(
        home.path(),
        None,
        &[
            "tool",
            "call",
            "-s",
            "obot-github",
            "create-item",
            "name:=ok",
            "--json",
        ],
        TEST_ENVS,
        None,
    )
    .await;
    assert!(
        gh_call_still_ok.status.success(),
        "logging out Registry must NOT break independent vMCP OAuth session: {}",
        String::from_utf8_lossy(&gh_call_still_ok.stderr)
    );
    assert_eq!(github_calls.load(Ordering::SeqCst), 1);

    // 5. Explicit least-privilege Obot Exec auth for Jira vMCP (`mcpServerIds: ["vmcp1jira"]`)
    let (jira_login_json, _jira_code, jira_token) =
        run_device_code_login_and_approve(home.path(), &jira_vmcp_url, &obot).await;
    assert_eq!(jira_login_json["grant"], "exec");
    assert_eq!(jira_login_json["provider"], "obot");
    assert_eq!(jira_login_json["scopes"], json!(["mcp:vmcp1jira"]));
    let jira_key = obot
        .issued_keys
        .read()
        .await
        .get(&jira_token)
        .cloned()
        .unwrap();
    assert!(!jira_key.can_access_api);
    assert_eq!(jira_key.mcp_server_ids, vec!["vmcp1jira"]);

    let jira_ensure_payload = json!({
        "name": "obot-jira",
        "target": { "kind": "http", "url": jira_vmcp_url }
    })
    .to_string();
    let jira_ensured = common::run_cli(
        home.path(),
        None,
        &["session", "ensure", "--from-stdin", "--json"],
        TEST_ENVS,
        Some(&jira_ensure_payload),
    )
    .await;
    assert!(
        jira_ensured.status.success(),
        "Jira vMCP ensure failed: {}",
        String::from_utf8_lossy(&jira_ensured.stderr)
    );
    let jira_call = common::run_cli(
        home.path(),
        None,
        &[
            "tool",
            "call",
            "-s",
            "obot-jira",
            "create-item",
            "name:=ticket1",
            "--json",
        ],
        TEST_ENVS,
        None,
    )
    .await;
    assert!(jira_call.status.success());
    assert_eq!(jira_calls.load(Ordering::SeqCst), 1);

    // Revoke Jira vMCP token on Obot -> call fails exit 4 without replay, re-login restores!
    obot.revoke_token(&jira_token).await;
    let jira_revoked_call = common::run_cli(
        home.path(),
        None,
        &[
            "tool",
            "call",
            "-s",
            "obot-jira",
            "create-item",
            "name:=ticket2",
            "--json",
        ],
        TEST_ENVS,
        None,
    )
    .await;
    assert_eq!(jira_revoked_call.status.code(), Some(4));
    assert_eq!(jira_calls.load(Ordering::SeqCst), 1);

    common::cleanup_sessions(home.path(), TEST_ENVS).await;
    let (_relogin_json, _re_code, _new_tok) =
        run_device_code_login_and_approve(home.path(), &jira_vmcp_url, &obot).await;
    let jira_restored = common::run_cli(
        home.path(),
        None,
        &["session", "ensure", "--from-stdin", "--json"],
        TEST_ENVS,
        Some(&jira_ensure_payload),
    )
    .await;
    assert!(
        jira_restored.status.success(),
        "Jira vMCP re-login must restore access: {}",
        String::from_utf8_lossy(&jira_restored.stderr)
    );

    // Verify tokenEnv mode enforces POST /api/api-keys/auth scope pre-validation:
    // Using a Jira vMCP-only token in `tokenEnv` for Registry search must fail closed (`needs_auth`)
    // instead of sending an under-scoped key to `/v0.1/servers`!
    let add_env_prov = common::run_cli(
        home.path(),
        None,
        &[
            "auth",
            "provider",
            "add",
            "obot-env",
            "--command",
            plugin_bin.to_str().unwrap(),
            "--config-json",
            r#"{"tokenEnv":"UNI_TEST_ENV_TOKEN"}"#,
            "--json",
        ],
        TEST_ENVS,
        None,
    )
    .await;
    assert!(add_env_prov.status.success());
    let add_env_reg = common::run_cli(
        home.path(),
        None,
        &[
            "registry",
            "add",
            "obot-env-reg",
            &obot.base_url,
            "--provider",
            "obot-env",
            "--json",
        ],
        TEST_ENVS,
        None,
    )
    .await;
    assert!(add_env_reg.status.success());
    let env_envs = [
        ("TEA_MCP_CREDENTIAL_STORE", "encrypted-file"),
        ("TEA_MCP_STORE_PASSPHRASE", "obot-e2e-passphrase"),
        ("UNI_TEST_ENV_TOKEN", _new_tok.as_str()),
    ];
    let under_scoped_search = common::run_cli(
        home.path(),
        None,
        &[
            "registry",
            "search",
            "jira",
            "--registry",
            "obot-env-reg",
            "--json",
        ],
        &env_envs,
        None,
    )
    .await;
    assert_eq!(
        under_scoped_search.status.code(),
        Some(4),
        "vMCP-only tokenEnv must be rejected for Registry discovery: {}",
        String::from_utf8_lossy(&under_scoped_search.stderr)
    );
    assert!(
        String::from_utf8_lossy(&under_scoped_search.stderr).contains("missing required scope"),
        "expected missing scope error, got: {}",
        String::from_utf8_lossy(&under_scoped_search.stderr)
    );

    common::cleanup_sessions(home.path(), TEST_ENVS).await;
}

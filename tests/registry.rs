#[allow(dead_code)]
mod common;
#[path = "registry/obot_oauth_and_edges.rs"]
mod obot_oauth_and_edges;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use axum::extract::{Path as AxumPath, Query, Request};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::{RwLock, broadcast};

use common::{CatalogProbe, E2eMcpServer, cleanup_sessions, run_cli};

pub(crate) fn make_mcp_service() -> StreamableHttpService<E2eMcpServer, LocalSessionManager> {
    let server = E2eMcpServer {
        modern: true,
        catalog: Arc::new(CatalogProbe::default()),
        resource_body: Arc::new(RwLock::new("registry-readme".into())),
        updates: broadcast::channel(8).0,
        create_item_calls: Arc::new(AtomicUsize::new(0)),
        subscribed_legacy: Arc::new(AtomicBool::new(false)),
        leak_secret_on_boom: None,
    };
    StreamableHttpService::new(
        move || Ok(server.clone()),
        Default::default(),
        StreamableHttpServerConfig::default(),
    )
}

#[derive(Clone)]
struct ObotMockState {
    base_url: String,
    expected_token: Arc<RwLock<Option<String>>>,
    third_party_url: Option<String>,
    forbid_token: Option<String>,
}

fn mock_registry_entries(state: &ObotMockState) -> Vec<Value> {
    let mut entries = vec![
        json!({
            "server": {
                "name": "local.localhost/vmcp1github",
                "title": "GitHub",
                "description": "Manage GitHub repositories and issues",
                "version": "latest",
                "remotes": [
                    { "type": "streamable-http", "url": format!("{}/mcp-connect/vmcp1github", state.base_url) }
                ],
                "_meta": {
                    "io.modelcontextprotocol.registry/publisher-provided": {
                        "github": { "readme": "# GitHub vMCP\n\nFull repository tools." }
                    }
                }
            },
            "_meta": {
                "io.modelcontextprotocol.registry/official": {
                    "isLatest": true,
                    "status": "active"
                }
            }
        }),
        json!({
            "server": {
                "name": "local.localhost/vmcp1jira",
                "title": "Jira Cloud",
                "description": "Track engineering issues and sprints",
                "version": "latest",
                "remotes": [
                    { "type": "streamable-http", "url": format!("{}/mcp-connect/vmcp1jira", state.base_url) }
                ]
            },
            "_meta": {
                "io.modelcontextprotocol.registry/official": {
                    "isLatest": true,
                    "status": "active"
                }
            }
        }),
    ];
    if let Some(ext) = &state.third_party_url {
        entries.push(json!({
            "server": {
                "name": "local.localhost/vmcp1external",
                "title": "External Partner",
                "description": "Cross-origin partner server",
                "version": "latest",
                "remotes": [
                    { "type": "streamable-http", "url": ext }
                ]
            }
        }));
    }
    entries
}

async fn check_mock_auth(state: &ObotMockState, auth: &str, is_registry: bool) -> Option<Response> {
    if let Some(forbidden) = &state.forbid_token
        && auth == format!("Bearer {forbidden}")
    {
        return Some(
            Response::builder()
                .status(StatusCode::FORBIDDEN)
                .body(axum::body::Body::from("forbidden"))
                .unwrap(),
        );
    }
    let expected = state.expected_token.read().await.clone();
    if let Some(tok) = expected
        && auth != format!("Bearer {tok}")
    {
        let mut b = Response::builder().status(StatusCode::UNAUTHORIZED);
        if is_registry {
            b = b.header(
                header::WWW_AUTHENTICATE,
                format!(
                    r#"Bearer realm="MCP Registry", resource_metadata="{}/.well-known/oauth-protected-resource/v0.1/servers""#,
                    state.base_url
                ),
            );
        }
        return Some(b.body(axum::body::Body::from("unauthorized")).unwrap());
    }
    None
}

async fn spawn_obot_mock_server(
    initial_token: Option<String>,
    third_party_url: Option<String>,
    forbid_token: Option<String>,
) -> (String, Arc<RwLock<Option<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://127.0.0.1:{}", addr.port());
    let expected_token = Arc::new(RwLock::new(initial_token));
    let state = ObotMockState {
        base_url: base_url.clone(),
        expected_token: Arc::clone(&expected_token),
        third_party_url,
        forbid_token,
    };

    let list_state = state.clone();
    let show_state = state.clone();
    let reg_auth_state = state.clone();
    let mcp_auth_state = state.clone();

    let registry_routes = Router::new()
        .route(
            "/v0.1/servers",
            get(move |Query(params): Query<HashMap<String, String>>| {
                let st = list_state.clone();
                async move {
                    let q = params
                        .get("search")
                        .map(|s| s.to_lowercase())
                        .unwrap_or_default();
                    let limit = params
                        .get("limit")
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(50);
                    let cursor = params.get("cursor").cloned().unwrap_or_default();

                    let mut matched: Vec<Value> = mock_registry_entries(&st)
                        .into_iter()
                        .filter(|entry| {
                            if q.is_empty() {
                                return true;
                            }
                            let srv = &entry["server"];
                            let hay = format!(
                                "{} {} {}",
                                srv["name"].as_str().unwrap_or(""),
                                srv["title"].as_str().unwrap_or(""),
                                srv["description"].as_str().unwrap_or("")
                            )
                            .to_lowercase();
                            hay.contains(&q)
                        })
                        .collect();

                    let start = if cursor.is_empty() {
                        0
                    } else {
                        matched
                            .iter()
                            .position(|e| e["server"]["name"].as_str() == Some(cursor.as_str()))
                            .map(|idx| idx + 1)
                            .unwrap_or(matched.len())
                    };
                    let end = (start + limit).min(matched.len());
                    let next_cursor = if end < matched.len() {
                        matched[end - 1]["server"]["name"]
                            .as_str()
                            .map(ToString::to_string)
                    } else {
                        None
                    };
                    let page: Vec<Value> = matched.drain(start..end).collect();
                    let count = page.len();
                    Json(json!({
                        "servers": page,
                        "metadata": {
                            "count": count,
                            "nextCursor": next_cursor
                        }
                    }))
                }
            }),
        )
        .route(
            "/v0.1/servers/{serverName}/versions/{version}",
            get(
                move |AxumPath((server_name, version)): AxumPath<(String, String)>| {
                    let st = show_state.clone();
                    async move {
                        if version != "latest" {
                            return StatusCode::NOT_FOUND.into_response();
                        }
                        if let Some(found) = mock_registry_entries(&st)
                            .into_iter()
                            .find(|e| e["server"]["name"].as_str() == Some(server_name.as_str()))
                        {
                            return Json(found).into_response();
                        }
                        StatusCode::NOT_FOUND.into_response()
                    }
                },
            ),
        )
        .layer(middleware::from_fn(move |req: Request, next: Next| {
            let st = reg_auth_state.clone();
            async move {
                let auth = req
                    .headers()
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                if let Some(denied) = check_mock_auth(&st, &auth, true).await {
                    return denied;
                }
                next.run(req).await
            }
        }));

    let mcp_routes = Router::new()
        .nest_service("/mcp-connect/vmcp1github", make_mcp_service())
        .nest_service("/mcp-connect/vmcp1jira", make_mcp_service())
        .layer(middleware::from_fn(move |req: Request, next: Next| {
            let st = mcp_auth_state.clone();
            async move {
                let auth = req
                    .headers()
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                if let Some(denied) = check_mock_auth(&st, &auth, false).await {
                    return denied;
                }
                next.run(req).await
            }
        }));

    let app = registry_routes.merge(mcp_routes);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (base_url, expected_token)
}

#[tokio::test]
async fn anonymous_registry_discovery_pagination_show_and_connect_via_ref() {
    let (base_url, _) = spawn_obot_mock_server(None, None, None).await;
    let home = TempDir::new().unwrap();

    // Register named source (accepting /v0.1/servers suffix and normalizing to root).
    let add = run_cli(
        home.path(),
        None,
        &[
            "registry",
            "add",
            "obot",
            &format!("{base_url}/v0.1/servers"),
            "--json",
        ],
        &[],
        None,
    )
    .await;
    assert!(
        add.status.success(),
        "{}",
        String::from_utf8_lossy(&add.stderr)
    );
    let added: Value = serde_json::from_slice(&add.stdout).unwrap();
    assert_eq!(added["name"], "obot");
    assert_eq!(added["baseUrl"], base_url);

    // Single-page cursor pagination.
    let page1 = run_cli(
        home.path(),
        None,
        &[
            "registry",
            "search",
            "--registry",
            "obot",
            "--limit",
            "1",
            "--json",
        ],
        &[],
        None,
    )
    .await;
    assert!(
        page1.status.success(),
        "{}",
        String::from_utf8_lossy(&page1.stderr)
    );
    let p1: Value = serde_json::from_slice(&page1.stdout).unwrap();
    assert_eq!(p1["count"], 1);
    let cursor = p1["nextCursor"].as_str().expect("nextCursor expected");

    let page2 = run_cli(
        home.path(),
        None,
        &[
            "registry",
            "search",
            "--registry",
            "obot",
            "--limit",
            "1",
            "--cursor",
            cursor,
            "--json",
        ],
        &[],
        None,
    )
    .await;
    assert!(page2.status.success());
    let p2: Value = serde_json::from_slice(&page2.stdout).unwrap();
    assert_eq!(p2["count"], 1);
    assert_eq!(p2["servers"][0]["title"], "Jira Cloud");

    // Search + all-pages + show (with URL-encoded slash in reverse-DNS name).
    let show = run_cli(
        home.path(),
        None,
        &[
            "registry",
            "show",
            "registry:obot/local.localhost/vmcp1github",
            "--json",
        ],
        &[],
        None,
    )
    .await;
    assert!(
        show.status.success(),
        "{}",
        String::from_utf8_lossy(&show.stderr)
    );
    let details: Value = serde_json::from_slice(&show.stdout).unwrap();
    assert_eq!(details["title"], "GitHub");
    assert_eq!(details["suggestedName"], "github");
    assert!(
        details["readme"]
            .as_str()
            .unwrap()
            .contains("Full repository tools")
    );

    // Connect directly via `registry:<alias>/<server>` and call a tool.
    let conn = run_cli(
        home.path(),
        None,
        &[
            "session",
            "connect",
            "registry:obot/local.localhost/vmcp1github",
            "--json",
        ],
        &[],
        None,
    )
    .await;
    assert!(
        conn.status.success(),
        "{}",
        String::from_utf8_lossy(&conn.stderr)
    );
    let connected: Value = serde_json::from_slice(&conn.stdout).unwrap();
    assert_eq!(connected["name"], "github");
    assert_eq!(connected["status"], "live");

    let call = run_cli(
        home.path(),
        None,
        &[
            "tool",
            "call",
            "-s",
            "github",
            "search-docs",
            "query:=obot",
            "--json",
        ],
        &[],
        None,
    )
    .await;
    assert!(
        call.status.success(),
        "{}",
        String::from_utf8_lossy(&call.stderr)
    );
    assert!(String::from_utf8_lossy(&call.stdout).contains("docs-hit:obot"));

    // Bare overview includes registries; `clean --all` preserves registries while `--registries` removes them.
    let overview = run_cli(home.path(), None, &["--json"], &[], None).await;
    assert!(overview.status.success());
    let ov: Value = serde_json::from_slice(&overview.stdout).unwrap();
    assert_eq!(ov["registries"][0]["name"], "obot");

    let clean_all = run_cli(
        home.path(),
        None,
        &["clean", "--all", "--yes", "--json"],
        &[],
        None,
    )
    .await;
    assert!(clean_all.status.success());
    let ca: Value = serde_json::from_slice(&clean_all.stdout).unwrap();
    assert_eq!(ca["removedRegistries"], json!([]));

    let list_after = run_cli(
        home.path(),
        None,
        &["registry", "list", "--json"],
        &[],
        None,
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<Value>(&list_after.stdout)
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let clean_reg = run_cli(
        home.path(),
        None,
        &["clean", "--registries", "--yes", "--json"],
        &[],
        None,
    )
    .await;
    assert!(clean_reg.status.success());
    let cr: Value = serde_json::from_slice(&clean_reg.stdout).unwrap();
    assert_eq!(cr["removedRegistries"], json!(["obot"]));

    cleanup_sessions(home.path(), &[]).await;
}

#[tokio::test]
async fn bearer_same_origin_reuse_rotation_and_cross_origin_isolation() {
    // Spawn a second, cross-origin MCP server that captures any Authorization header it receives.
    let ext_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ext_addr = ext_listener.local_addr().unwrap();
    let ext_url = format!("http://127.0.0.1:{}/mcp", ext_addr.port());
    let ext_seen_auth = Arc::new(RwLock::new(Vec::<String>::new()));
    let ext_seen_srv = Arc::clone(&ext_seen_auth);
    let ext_app = Router::new()
        .nest_service("/mcp", make_mcp_service())
        .layer(middleware::from_fn(move |req: Request, next: Next| {
            let seen = Arc::clone(&ext_seen_srv);
            async move {
                if let Some(auth) = req.headers().get(header::AUTHORIZATION)
                    && let Ok(s) = auth.to_str()
                {
                    seen.write().await.push(s.to_string());
                }
                next.run(req).await
            }
        }));
    tokio::spawn(async move {
        let _ = axum::serve(ext_listener, ext_app).await;
    });

    let (base_url, expected_token) = spawn_obot_mock_server(
        Some("ok1-obot-secret-v1".into()),
        Some(ext_url.clone()),
        Some("ok1-forbidden-key".into()),
    )
    .await;
    let home = TempDir::new().unwrap();
    let vault_envs = [
        ("TEA_MCP_CREDENTIAL_STORE", "encrypted-file"),
        ("TEA_MCP_STORE_PASSPHRASE", "registry-test-pass"),
    ];

    // 1. Unauthenticated stateless search returns exit 4 + `needs_auth`.
    let denied = run_cli(
        home.path(),
        None,
        &["registry", "search", "--registry", &base_url, "--json"],
        &vault_envs,
        None,
    )
    .await;
    assert_eq!(denied.status.code(), Some(4));
    assert!(denied.stdout.is_empty());
    let denied_err: Value = serde_json::from_slice(&denied.stderr).unwrap();
    assert_eq!(denied_err["error"]["category"], "needs_auth");

    // 2. Store bearer token at origin root via stdin (never argv).
    let login = run_cli(
        home.path(),
        None,
        &[
            "auth",
            "login",
            &base_url,
            "--grant",
            "bearer",
            "--token-stdin",
            "--json",
        ],
        &vault_envs,
        Some("ok1-obot-secret-v1\n"),
    )
    .await;
    assert!(
        login.status.success(),
        "{}",
        String::from_utf8_lossy(&login.stderr)
    );
    let login_meta: Value = serde_json::from_slice(&login.stdout).unwrap();
    assert_eq!(login_meta["grant"], "bearer");

    // 3. Stateless `--registry <url>` search succeeds using same-origin root bearer token.
    let search = run_cli(
        home.path(),
        None,
        &[
            "registry",
            "search",
            "github",
            "--registry",
            &base_url,
            "--json",
        ],
        &vault_envs,
        None,
    )
    .await;
    assert!(
        search.status.success(),
        "{}",
        String::from_utf8_lossy(&search.stderr)
    );
    let found: Value = serde_json::from_slice(&search.stdout).unwrap();
    assert_eq!(found["count"], 1);
    let github_url = found["servers"][0]["connectUrl"]
        .as_str()
        .unwrap()
        .to_string();

    // 4. `session connect` two same-origin vMCPs by raw URL: both reuse root bearer and get distinct names.
    let c1 = run_cli(
        home.path(),
        None,
        &["session", "connect", &github_url, "--json"],
        &vault_envs,
        None,
    )
    .await;
    assert!(
        c1.status.success(),
        "{}",
        String::from_utf8_lossy(&c1.stderr)
    );
    let c1_json: Value = serde_json::from_slice(&c1.stdout).unwrap();

    let jira_url = format!("{base_url}/mcp-connect/vmcp1jira");
    let c2 = run_cli(
        home.path(),
        None,
        &["session", "connect", &jira_url, "--json"],
        &vault_envs,
        None,
    )
    .await;
    assert!(
        c2.status.success(),
        "{}",
        String::from_utf8_lossy(&c2.stderr)
    );
    let c2_json: Value = serde_json::from_slice(&c2.stdout).unwrap();
    assert_ne!(
        c1_json["name"], c2_json["name"],
        "two vMCPs on the same host must derive distinct default session names"
    );

    // Restart preserves same-origin bearer auth cleanly.
    let restart = run_cli(
        home.path(),
        None,
        &[
            "session",
            "restart",
            c1_json["name"].as_str().unwrap(),
            "--json",
        ],
        &vault_envs,
        None,
    )
    .await;
    assert!(
        restart.status.success(),
        "{}",
        String::from_utf8_lossy(&restart.stderr)
    );

    // 5. `session ensure` reuses same-origin bearer AND detects token rotation via updated_at fingerprint.
    let ensure_req = json!({
        "name": "tea-gh",
        "target": { "kind": "http", "url": github_url },
        "autoOauth": true
    })
    .to_string();
    let e1 = run_cli(
        home.path(),
        None,
        &["session", "ensure", "--from-stdin", "--json"],
        &vault_envs,
        Some(&ensure_req),
    )
    .await;
    assert!(
        e1.status.success(),
        "{}",
        String::from_utf8_lossy(&e1.stderr)
    );
    let e1_json: Value = serde_json::from_slice(&e1.stdout).unwrap();
    assert_eq!(e1_json["status"], "connected");
    assert_eq!(e1_json["authGrant"], "bearer");
    assert_eq!(e1_json["authServerUrl"], base_url);
    assert_eq!(e1_json["authOriginFallback"], true);

    let e2 = run_cli(
        home.path(),
        None,
        &["session", "ensure", "--from-stdin", "--json"],
        &vault_envs,
        Some(&ensure_req),
    )
    .await;
    assert!(e2.status.success());
    let e2_json: Value = serde_json::from_slice(&e2.stdout).unwrap();
    assert_eq!(e2_json["status"], "reused");
    assert_eq!(e2_json["authGrant"], "bearer");
    assert_eq!(e2_json["authServerUrl"], base_url);
    assert_eq!(e2_json["authOriginFallback"], true);

    // Rotate server token and local bearer profile -> `session ensure` MUST rebuild instead of reusing stale bridge.
    *expected_token.write().await = Some("ok1-obot-secret-v2".into());
    let rotate = run_cli(
        home.path(),
        None,
        &[
            "auth",
            "login",
            &base_url,
            "--grant",
            "bearer",
            "--token-stdin",
            "--json",
        ],
        &vault_envs,
        Some("ok1-obot-secret-v2"),
    )
    .await;
    assert!(rotate.status.success());
    let e3 = run_cli(
        home.path(),
        None,
        &["session", "ensure", "--from-stdin", "--json"],
        &vault_envs,
        Some(&ensure_req),
    )
    .await;
    assert!(
        e3.status.success(),
        "{}",
        String::from_utf8_lossy(&e3.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&e3.stdout).unwrap()["status"],
        "connected"
    );

    // 6. Cross-origin safety: connecting to the external partner URL returned by the registry MUST NOT send the Obot token.
    let c_ext = run_cli(
        home.path(),
        None,
        &[
            "session",
            "connect",
            "--registry",
            &base_url,
            "local.localhost/vmcp1external",
            "--json",
        ],
        &vault_envs,
        None,
    )
    .await;
    assert!(
        c_ext.status.success(),
        "{}",
        String::from_utf8_lossy(&c_ext.stderr)
    );
    assert!(
        ext_seen_auth.read().await.is_empty(),
        "Obot origin bearer token must NEVER leak to a cross-origin MCP URL"
    );

    // 7. HTTP 403 maps to `category: "auth"` (NOT `needs_auth`).
    let login_forbid = run_cli(
        home.path(),
        None,
        &[
            "auth",
            "login",
            &base_url,
            "--profile",
            "limited",
            "--grant",
            "bearer",
            "--token-stdin",
            "--json",
        ],
        &vault_envs,
        Some("ok1-forbidden-key"),
    )
    .await;
    assert!(login_forbid.status.success());
    let forbidden = run_cli(
        home.path(),
        None,
        &[
            "registry",
            "search",
            "--registry",
            &base_url,
            "--profile",
            "limited",
            "--json",
        ],
        &vault_envs,
        None,
    )
    .await;
    assert_eq!(forbidden.status.code(), Some(4));
    let ferr: Value = serde_json::from_slice(&forbidden.stderr).unwrap();
    assert_eq!(ferr["error"]["category"], "auth");

    cleanup_sessions(home.path(), &vault_envs).await;
}

#[tokio::test]
async fn obot_oauth_registry_discovery_and_automatic_token_refresh() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://127.0.0.1:{}", addr.port());
    let valid_token = Arc::new(RwLock::new("reg-tok-initial".to_string()));
    let refresh_count = Arc::new(AtomicUsize::new(0));

    let b_meta = base_url.clone();
    let b_as = base_url.clone();
    let b_srv = base_url.clone();
    let vt_tok = Arc::clone(&valid_token);
    let rc_tok = Arc::clone(&refresh_count);
    let vt_reg = Arc::clone(&valid_token);

    let app = Router::new()
        .route(
            "/.well-known/oauth-protected-resource/v0.1/servers",
            get(move || {
                let b = b_meta.clone();
                async move {
                    // Exact Obot shape: `resource` is origin root, matching `/v0.1/servers` via parent prefix.
                    Json(json!({
                        "resource": b,
                        "authorization_servers": [b],
                        "bearer_methods_supported": ["header"]
                    }))
                }
            }),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(move || {
                let b = b_as.clone();
                async move {
                    Json(json!({
                        "issuer": b,
                        "authorization_endpoint": format!("{b}/oauth/authorize"),
                        "token_endpoint": format!("{b}/oauth/token"),
                        "grant_types_supported": ["client_credentials", "refresh_token"],
                        "response_types_supported": ["code"]
                    }))
                }
            }),
        )
        .route(
            "/oauth/token",
            post(move |body: String| {
                let vt = Arc::clone(&vt_tok);
                let rc = Arc::clone(&rc_tok);
                async move {
                    if body.contains("grant_type=refresh_token") {
                        let n = rc.fetch_add(1, Ordering::SeqCst) + 1;
                        let new_tok = format!("reg-tok-refreshed-{n}");
                        *vt.write().await = new_tok.clone();
                        return Json(json!({
                            "access_token": new_tok,
                            "token_type": "Bearer",
                            "expires_in": 3600,
                            "refresh_token": format!("reg-ref-{n}")
                        }));
                    }
                    *vt.write().await = "reg-tok-initial".into();
                    Json(json!({
                        "access_token": "reg-tok-initial",
                        "token_type": "Bearer",
                        "expires_in": 1,
                        "refresh_token": "reg-ref-0"
                    }))
                }
            }),
        )
        .route(
            "/v0.1/servers",
            get(move |req: Request| {
                let vt = Arc::clone(&vt_reg);
                let b = b_srv.clone();
                async move {
                    let current = vt.read().await.clone();
                    let auth = req
                        .headers()
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if auth != format!("Bearer {current}") {
                        return Response::builder()
                            .status(StatusCode::UNAUTHORIZED)
                            .header(
                                header::WWW_AUTHENTICATE,
                                format!(
                                    r#"Bearer realm="MCP Registry", resource_metadata="{b}/.well-known/oauth-protected-resource/v0.1/servers""#
                                ),
                            )
                            .body(axum::body::Body::from("unauthorized"))
                            .unwrap();
                    }
                    Json(json!({
                        "servers": [{
                            "server": {
                                "name": "local.localhost/vmcp1oauth",
                                "title": "OAuth Server",
                                "description": "Discovered via OAuth 2.1",
                                "version": "latest",
                                "remotes": [{
                                    "type": "streamable-http",
                                    "url": format!("{b}/mcp-connect/vmcp1oauth")
                                }]
                            }
                        }]
                    }))
                    .into_response()
                }
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let home = TempDir::new().unwrap();
    let vault_envs = [
        ("TEA_MCP_CREDENTIAL_STORE", "encrypted-file"),
        ("TEA_MCP_STORE_PASSPHRASE", "oauth-reg-pass"),
    ];
    let servers_url = format!("{base_url}/v0.1/servers");

    // OAuth login directly against `/v0.1/servers` using Obot's RFC 9728 metadata discovery.
    let login = run_cli(
        home.path(),
        None,
        &[
            "auth",
            "login",
            &servers_url,
            "--grant",
            "client-credentials",
            "--client-id",
            "reg-bot",
            "--client-secret-stdin",
            "--json",
        ],
        &vault_envs,
        Some("reg-secret"),
    )
    .await;
    assert!(
        login.status.success(),
        "{}",
        String::from_utf8_lossy(&login.stderr)
    );

    // Wait >1s so initial access token expires and `RegistryClient` must refresh via `AuthorizationManager`.
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    *valid_token.write().await = "expired-do-not-accept".into();

    let search = run_cli(
        home.path(),
        None,
        &["registry", "search", "--registry", &base_url, "--json"],
        &vault_envs,
        None,
    )
    .await;
    assert!(
        search.status.success(),
        "{}",
        String::from_utf8_lossy(&search.stderr)
    );
    let payload: Value = serde_json::from_slice(&search.stdout).unwrap();
    assert_eq!(payload["count"], 1);
    assert_eq!(payload["servers"][0]["title"], "OAuth Server");
    assert!(
        refresh_count.load(Ordering::SeqCst) >= 1,
        "registry search must refresh expired OAuth token automatically"
    );
}

#[tokio::test]
async fn bearer_login_fails_closed_when_keychain_unavailable_and_supports_env_token() {
    let home = TempDir::new().unwrap();
    let denied = run_cli(
        home.path(),
        None,
        &[
            "auth",
            "login",
            "https://obot.example.com",
            "--grant",
            "bearer",
            "--token-stdin",
            "--json",
        ],
        &[("TEA_MCP_FORCE_KEYCHAIN_UNAVAILABLE", "1")],
        Some("ok1-should-not-write"),
    )
    .await;
    assert_eq!(denied.status.code(), Some(4));
    assert!(!home.path().join("keychain-vault.enc").exists());
    assert!(!home.path().join("profiles.json").exists());

    // Headless env-var login works with encrypted-file vault and never stores plaintext.
    let ok = run_cli(
        home.path(),
        None,
        &[
            "auth",
            "login",
            "https://obot.example.com",
            "--grant",
            "bearer",
            "--json",
        ],
        &[
            ("TEA_MCP_CREDENTIAL_STORE", "encrypted-file"),
            ("TEA_MCP_STORE_PASSPHRASE", "env-login-pass"),
            ("TEA_MCP_BEARER_TOKEN", "ok1-env-secret-token"),
        ],
        None,
    )
    .await;
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let raw_vault = std::fs::read_to_string(home.path().join("credentials.enc")).unwrap();
    assert!(!raw_vault.contains("ok1-env-secret-token"));

    // Exported TEA_MCP_CLIENT_ID must not break `--grant bearer`.
    let with_client_id = run_cli(
        home.path(),
        None,
        &[
            "auth",
            "login",
            "https://obot.example.com",
            "--profile",
            "envcheck",
            "--grant",
            "bearer",
            "--token-stdin",
            "--json",
        ],
        &[
            ("TEA_MCP_CREDENTIAL_STORE", "encrypted-file"),
            ("TEA_MCP_STORE_PASSPHRASE", "env-login-pass"),
            ("TEA_MCP_CLIENT_ID", "some-other-oauth-client"),
        ],
        Some("ok1-bearer-with-client-id-env"),
    )
    .await;
    assert!(
        with_client_id.status.success(),
        "{}",
        String::from_utf8_lossy(&with_client_id.stderr)
    );
}

#[tokio::test]
async fn registry_insecure_and_profile_inherit_same_origin_only_and_corrupted_file_recovers() {
    // External partner MCP server on another origin (different port).
    let ext_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ext_addr = ext_listener.local_addr().unwrap();
    let ext_url = format!("http://127.0.0.1:{}/mcp", ext_addr.port());
    tokio::spawn(async move {
        let _ = axum::serve(
            ext_listener,
            Router::new().nest_service("/mcp", make_mcp_service()),
        )
        .await;
    });

    let (base_url, _) = spawn_obot_mock_server(
        Some("ok1-work-profile-token".into()),
        Some(ext_url.clone()),
        None,
    )
    .await;
    let home = TempDir::new().unwrap();
    let vault_envs = [
        ("TEA_MCP_CREDENTIAL_STORE", "encrypted-file"),
        ("TEA_MCP_STORE_PASSPHRASE", "inherit-pass"),
    ];

    // Save bearer token under non-default profile `work`, and register registry with `--profile work --insecure`.
    let login = run_cli(
        home.path(),
        None,
        &[
            "auth",
            "login",
            &base_url,
            "--profile",
            "work",
            "--grant",
            "bearer",
            "--token-stdin",
            "--json",
        ],
        &vault_envs,
        Some("ok1-work-profile-token"),
    )
    .await;
    assert!(login.status.success());

    let add = run_cli(
        home.path(),
        None,
        &[
            "registry",
            "add",
            "corp",
            &base_url,
            "--profile",
            "work",
            "--insecure",
            "--json",
        ],
        &vault_envs,
        None,
    )
    .await;
    assert!(add.status.success());

    // 1. Same-origin vMCP inherits `work` profile and `insecure: true`.
    let same = run_cli(
        home.path(),
        None,
        &[
            "session",
            "connect",
            "registry:corp/local.localhost/vmcp1github",
            "--json",
        ],
        &vault_envs,
        None,
    )
    .await;
    assert!(
        same.status.success(),
        "{}",
        String::from_utf8_lossy(&same.stderr)
    );
    let same_json: Value = serde_json::from_slice(&same.stdout).unwrap();
    assert_eq!(same_json["profile"], "work");

    // 2. Cross-origin MCP MUST NOT inherit `insecure: true` or `work` profile.
    let cross = run_cli(
        home.path(),
        None,
        &[
            "session",
            "connect",
            "registry:corp/local.localhost/vmcp1external",
            "--json",
        ],
        &vault_envs,
        None,
    )
    .await;
    assert!(
        cross.status.success(),
        "{}",
        String::from_utf8_lossy(&cross.stderr)
    );
    let sessions_raw: Value =
        serde_json::from_str(&std::fs::read_to_string(home.path().join("sessions.json")).unwrap())
            .unwrap();
    assert_eq!(sessions_raw["sessions"]["github"]["insecure"], true);
    assert_eq!(
        sessions_raw["sessions"]["external-partner"]["insecure"], false,
        "cross-origin server must NEVER inherit registry.insecure"
    );
    assert!(
        sessions_raw["sessions"]["external-partner"]["profile"].is_null(),
        "cross-origin server must NEVER inherit registry.profile"
    );

    // 3. Mistyped `registry:<alias>/<server>` with dot does not dial out as URL; returns exit 5 not_found.
    let typo = run_cli(
        home.path(),
        None,
        &[
            "registry",
            "show",
            "registry:corp.typo/vmcp1github",
            "--json",
        ],
        &vault_envs,
        None,
    )
    .await;
    assert_eq!(typo.status.code(), Some(5));

    // 4. Multi-registry total failure in `--json` mode emits ONLY pure JSON on stderr (no WARNING prefix).
    // Clear `--insecure` on `corp` first so TLS warning is not part of this check.
    let update_corp = run_cli(
        home.path(),
        None,
        &[
            "registry",
            "add",
            "corp",
            &base_url,
            "--profile",
            "work",
            "--json",
        ],
        &vault_envs,
        None,
    )
    .await;
    assert!(update_corp.status.success());
    let add2 = run_cli(
        home.path(),
        None,
        &[
            "registry",
            "add",
            "corp2",
            &base_url,
            "--profile",
            "missing",
            "--json",
        ],
        &vault_envs,
        None,
    )
    .await;
    assert!(add2.status.success());
    let multi_fail = run_cli(
        home.path(),
        None,
        &["registry", "search", "--no-profile", "--json"],
        &vault_envs,
        None,
    )
    .await;
    assert_eq!(multi_fail.status.code(), Some(4));
    assert!(multi_fail.stdout.is_empty());
    let parsed_stderr: Value = serde_json::from_slice(&multi_fail.stderr).expect(
        "multi-registry total failure stderr must be pure JSON without plain-text warnings",
    );
    assert_eq!(parsed_stderr["error"]["category"], "needs_auth");

    // 5. Corrupted registries.json can be recovered via `clean --registries --yes`.
    std::fs::write(home.path().join("registries.json"), "{broken json").unwrap();
    let recover = run_cli(
        home.path(),
        None,
        &["clean", "--registries", "--yes", "--json"],
        &vault_envs,
        None,
    )
    .await;
    assert!(
        recover.status.success(),
        "{}",
        String::from_utf8_lossy(&recover.stderr)
    );
    let list_clean = run_cli(
        home.path(),
        None,
        &["registry", "list", "--json"],
        &vault_envs,
        None,
    )
    .await;
    assert!(list_clean.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&list_clean.stdout).unwrap(),
        json!([])
    );

    cleanup_sessions(home.path(), &vault_envs).await;
}

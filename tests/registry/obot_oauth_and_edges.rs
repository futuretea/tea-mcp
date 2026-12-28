use std::collections::HashMap;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::extract::{Path as AxumPath, Query, Request};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::Mutex;
use url::Url;

use crate::common::{cleanup_sessions, run_cli};
use crate::make_mcp_service;

const VAULT_ENVS: &[(&str, &str)] = &[
    ("TEA_MCP_CREDENTIAL_STORE", "encrypted-file"),
    ("TEA_MCP_STORE_PASSPHRASE", "registry-integration-pass"),
];

/// Run `tea-mcp auth login <target> --progress-jsonl --redirect-url-stdin --no-open`
/// simulating a host TUI (like Tea) driving PKCE + DCR via loopback callback.
async fn run_mediated_pkce_login(
    home: &Path,
    target_url: &str,
    expected_challenges: &Arc<Mutex<HashMap<String, String>>>,
) {
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_tea-mcp"))
        .args([
            "auth",
            "login",
            target_url,
            "--progress-jsonl",
            "--redirect-url-stdin",
            "--no-open",
        ])
        .env("TEA_MCP_HOME", home)
        .env_remove("CI")
        .env_remove("TEA_MCP_NO_PROMPT")
        .env("TEA_MCP_CREDENTIAL_STORE", "encrypted-file")
        .env("TEA_MCP_STORE_PASSPHRASE", "registry-integration-pass")
        .env("NO_COLOR", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mediated auth login");

    // Keep stdin open to verify loopback callback exits cleanly without hanging on stdin.
    let _stdin = child.stdin.take().unwrap();
    let mut stderr = BufReader::new(child.stderr.take().unwrap());

    let mut auth_url = None;
    let mut seen = Vec::new();
    let mut line = String::new();
    for _ in 0..20 {
        line.clear();
        let n = tokio::time::timeout(Duration::from_secs(10), stderr.read_line(&mut line))
            .await
            .expect("stderr progress timeout")
            .unwrap();
        if n == 0 {
            break;
        }
        seen.push(line.trim().to_string());
        if let Ok(v) = serde_json::from_str::<Value>(line.trim())
            && v["event"] == "authorization_url"
        {
            auth_url = v["url"].as_str().map(str::to_string);
            break;
        }
    }
    let auth_url = auth_url.unwrap_or_else(|| {
        panic!("expected authorization_url progress event for `{target_url}`, got: {seen:?}")
    });

    let parsed = Url::parse(&auth_url).expect("valid auth URL");
    let query: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
    assert_eq!(query.get("response_type").map(String::as_str), Some("code"));
    assert_eq!(
        query.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    let challenge = query.get("code_challenge").expect("code_challenge").clone();
    let state = query.get("state").expect("state").clone();
    let redirect_uri = query.get("redirect_uri").expect("redirect_uri").clone();

    let code = format!("code-{state}");
    expected_challenges
        .lock()
        .await
        .insert(code.clone(), challenge);

    let mut cb = Url::parse(&redirect_uri).unwrap();
    cb.query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &state);
    let resp = reqwest::get(cb)
        .await
        .expect("send OAuth loopback callback");
    assert!(resp.status().is_success());

    let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .expect("mediated auth login timed out after callback")
        .unwrap();
    assert!(
        status.success(),
        "mediated auth login for `{target_url}` failed with {status}"
    );
}

#[tokio::test]
async fn obot_full_two_stage_mediated_oauth_pkce_dcr_and_per_vmcp_isolation() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://127.0.0.1:{}", addr.port());

    let expected_challenges: Arc<Mutex<HashMap<String, String>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let per_vmcp_register_hits = Arc::new(AtomicUsize::new(0));
    let per_vmcp_token_hits = Arc::new(AtomicUsize::new(0));

    let b_reg_prm = base.clone();
    let b_mcp_prm = base.clone();
    let b_root_as = base.clone();
    let b_mcp_as = base.clone();
    let b_list = base.clone();
    let ch_root = Arc::clone(&expected_challenges);
    let ch_mcp = Arc::clone(&expected_challenges);
    let reg_hits = Arc::clone(&per_vmcp_register_hits);
    let tok_hits = Arc::clone(&per_vmcp_token_hits);

    let alpha_mcp = Router::new()
        .nest_service("/mcp-connect/vmcp1alpha", make_mcp_service())
        .layer(middleware::from_fn(
            move |req: Request, next: Next| async move {
                let auth = req
                    .headers()
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth != "Bearer vmcp-alpha-pkce-tok" {
                    return Response::builder()
                        .status(StatusCode::UNAUTHORIZED)
                        .body(axum::body::Body::from("alpha unauthorized"))
                        .unwrap();
                }
                next.run(req).await
            },
        ));

    let beta_mcp = Router::new()
        .nest_service("/mcp-connect/vmcp1beta", make_mcp_service())
        .layer(middleware::from_fn(
            move |req: Request, next: Next| async move {
                let auth = req
                    .headers()
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth != "Bearer vmcp-beta-pkce-tok" {
                    return Response::builder()
                        .status(StatusCode::UNAUTHORIZED)
                        .body(axum::body::Body::from("beta unauthorized"))
                        .unwrap();
                }
                next.run(req).await
            },
        ));

    let app = Router::new()
        // Obot registry protected resource metadata (exact upstream shape: resource = baseURL)
        .route(
            "/.well-known/oauth-protected-resource/v0.1/servers",
            get(move || {
                let b = b_reg_prm.clone();
                async move {
                    Json(json!({
                        "resource": b,
                        "authorization_servers": [b],
                        "bearer_methods_supported": ["header"]
                    }))
                }
            }),
        )
        // Obot per-vMCP protected resource metadata (exact upstream shape: authorization_servers = [base/{mcp_id}])
        .route(
            "/.well-known/oauth-protected-resource/mcp-connect/{mcp_id}",
            get(move |AxumPath(mcp_id): AxumPath<String>| {
                let b = b_mcp_prm.clone();
                async move {
                    Json(json!({
                        "resource_name": "Obot MCP Gateway",
                        "resource": format!("{b}/mcp-connect/{mcp_id}"),
                        "authorization_servers": [format!("{b}/{mcp_id}")],
                        "bearer_methods_supported": ["header"]
                    }))
                }
            }),
        )
        // Root AS metadata for registry OAuth
        .route(
            "/.well-known/oauth-authorization-server",
            get(move || {
                let b = b_root_as.clone();
                async move {
                    Json(json!({
                        "issuer": b,
                        "authorization_endpoint": format!("{b}/oauth/authorize"),
                        "token_endpoint": format!("{b}/oauth/token"),
                        "registration_endpoint": format!("{b}/oauth/register"),
                        "grant_types_supported": ["authorization_code", "refresh_token"],
                        "response_types_supported": ["code"],
                        "code_challenge_methods_supported": ["S256"]
                    }))
                }
            }),
        )
        // Per-vMCP RFC 8414 path-inserted AS metadata (exact Obot shape)
        .route(
            "/.well-known/oauth-authorization-server/{mcp_id}",
            get(move |AxumPath(mcp_id): AxumPath<String>| {
                let b = b_mcp_as.clone();
                async move {
                    Json(json!({
                        "issuer": format!("{b}/{mcp_id}"),
                        "authorization_endpoint": format!("{b}/oauth/authorize/{mcp_id}"),
                        "token_endpoint": format!("{b}/oauth/token/{mcp_id}"),
                        "registration_endpoint": format!("{b}/oauth/register/{mcp_id}"),
                        "grant_types_supported": ["authorization_code", "refresh_token"],
                        "response_types_supported": ["code"],
                        "code_challenge_methods_supported": ["S256"]
                    }))
                }
            }),
        )
        .route(
            "/oauth/register",
            post(|Json(body): Json<Value>| async move {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "client_id": "obot-dcr-registry-client",
                        "redirect_uris": body["redirect_uris"],
                        "grant_types": ["authorization_code", "refresh_token"],
                        "response_types": ["code"],
                        "token_endpoint_auth_method": "none"
                    })),
                )
            }),
        )
        .route(
            "/oauth/register/{mcp_id}",
            post(
                move |AxumPath(mcp_id): AxumPath<String>, Json(body): Json<Value>| {
                    let hits = Arc::clone(&reg_hits);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        (
                            StatusCode::CREATED,
                            Json(json!({
                                "client_id": format!("obot-dcr-{mcp_id}"),
                                "redirect_uris": body["redirect_uris"],
                                "grant_types": ["authorization_code", "refresh_token"],
                                "response_types": ["code"],
                                "token_endpoint_auth_method": "none"
                            })),
                        )
                    }
                },
            ),
        )
        .route(
            "/oauth/token",
            post(move |body: String| {
                let ch = Arc::clone(&ch_root);
                async move {
                    verify_pkce_form(&body, &ch).await;
                    Json(json!({
                        "access_token": "registry-pkce-tok",
                        "refresh_token": "registry-pkce-ref",
                        "token_type": "Bearer",
                        "expires_in": 3600
                    }))
                }
            }),
        )
        .route(
            "/oauth/token/{mcp_id}",
            post(move |AxumPath(mcp_id): AxumPath<String>, body: String| {
                let ch = Arc::clone(&ch_mcp);
                let hits = Arc::clone(&tok_hits);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    verify_pkce_form(&body, &ch).await;
                    let tok = match mcp_id.as_str() {
                        "vmcp1alpha" => "vmcp-alpha-pkce-tok",
                        "vmcp1beta" => "vmcp-beta-pkce-tok",
                        other => panic!("unexpected mcp_id `{other}`"),
                    };
                    Json(json!({
                        "access_token": tok,
                        "refresh_token": format!("ref-{mcp_id}"),
                        "token_type": "Bearer",
                        "expires_in": 3600
                    }))
                }
            }),
        )
        .route(
            "/v0.1/servers",
            get(move |req: Request| {
                let b = b_list.clone();
                async move {
                    let auth = req
                        .headers()
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if auth != "Bearer registry-pkce-tok" {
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
                        "servers": [
                            {
                                "server": {
                                    "name": "local.localhost/vmcp1alpha",
                                    "title": "Alpha Service",
                                    "description": "First vMCP",
                                    "version": "latest",
                                    "remotes": [{
                                        "type": "streamable-http",
                                        "url": format!("{b}/mcp-connect/vmcp1alpha")
                                    }]
                                }
                            },
                            {
                                "server": {
                                    "name": "local.localhost/vmcp1beta",
                                    "title": "Beta Service",
                                    "description": "Second vMCP",
                                    "version": "latest",
                                    "remotes": [{
                                        "type": "streamable-http",
                                        "url": format!("{b}/mcp-connect/vmcp1beta")
                                    }]
                                }
                            }
                        ]
                    }))
                    .into_response()
                }
            }),
        )
        .merge(alpha_mcp)
        .merge(beta_mcp);

    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let home = TempDir::new().unwrap();

    // 1. Unauthenticated registry search returns exit 4 + `needs_auth`.
    let denied = run_cli(
        home.path(),
        None,
        &["registry", "search", "--registry", &base, "--json"],
        VAULT_ENVS,
        None,
    )
    .await;
    assert_eq!(denied.status.code(), Some(4));
    assert_eq!(
        serde_json::from_slice::<Value>(&denied.stderr).unwrap()["error"]["category"],
        "needs_auth"
    );

    // 2. Stage 1: mediated PKCE+DCR login for Registry (`/v0.1/servers`).
    let registry_auth_url = format!("{base}/v0.1/servers");
    run_mediated_pkce_login(home.path(), &registry_auth_url, &expected_challenges).await;

    let search = run_cli(
        home.path(),
        None,
        &["registry", "search", "--registry", &base, "--json"],
        VAULT_ENVS,
        None,
    )
    .await;
    assert!(
        search.status.success(),
        "{}",
        String::from_utf8_lossy(&search.stderr)
    );
    let listed: Value = serde_json::from_slice(&search.stdout).unwrap();
    assert_eq!(listed["count"], 2);
    let alpha_url = listed["servers"][0]["connectUrl"]
        .as_str()
        .unwrap()
        .to_string();
    let beta_url = listed["servers"][1]["connectUrl"]
        .as_str()
        .unwrap()
        .to_string();

    // 3. Connecting to `vmcp1alpha` before per-vMCP login MUST fail with `needs_auth`
    //    (Registry OAuth token must NOT leak across paths to `/mcp-connect/vmcp1alpha`).
    let alpha_ensure = json!({
        "name": "tea-alpha",
        "target": { "kind": "http", "url": alpha_url },
        "autoOauth": true
    })
    .to_string();
    let alpha_pre = run_cli(
        home.path(),
        None,
        &["session", "ensure", "--from-stdin", "--json"],
        VAULT_ENVS,
        Some(&alpha_ensure),
    )
    .await;
    assert_eq!(alpha_pre.status.code(), Some(4));
    assert_eq!(
        serde_json::from_slice::<Value>(&alpha_pre.stderr).unwrap()["error"]["category"],
        "needs_auth"
    );

    // 4. Stage 2: mediated PKCE+DCR login specifically for `vmcp1alpha` via RFC 8414 path-inserted AS.
    run_mediated_pkce_login(home.path(), &alpha_url, &expected_challenges).await;
    assert_eq!(per_vmcp_register_hits.load(Ordering::SeqCst), 1);
    assert_eq!(per_vmcp_token_hits.load(Ordering::SeqCst), 1);

    let alpha_ok = run_cli(
        home.path(),
        None,
        &["session", "ensure", "--from-stdin", "--json"],
        VAULT_ENVS,
        Some(&alpha_ensure),
    )
    .await;
    assert!(
        alpha_ok.status.success(),
        "{}",
        String::from_utf8_lossy(&alpha_ok.stderr)
    );
    let alpha_ok_json: Value = serde_json::from_slice(&alpha_ok.stdout).unwrap();
    assert_eq!(alpha_ok_json["status"], "connected");
    assert_eq!(alpha_ok_json["authGrant"], "authorization-code");
    assert_eq!(alpha_ok_json["authServerUrl"], alpha_url);
    assert_eq!(alpha_ok_json["authOriginFallback"], false);

    let call = run_cli(
        home.path(),
        None,
        &[
            "tool",
            "call",
            "-s",
            "tea-alpha",
            "search-docs",
            "query:=pkce-ok",
            "--json",
        ],
        VAULT_ENVS,
        None,
    )
    .await;
    assert!(
        call.status.success(),
        "{}",
        String::from_utf8_lossy(&call.stderr)
    );
    assert!(String::from_utf8_lossy(&call.stdout).contains("docs-hit:pkce-ok"));

    // 5. Per-vMCP OAuth isolation: `vmcp1beta` MUST still return `needs_auth` (never borrows `vmcp1alpha` token).
    let beta_ensure = json!({
        "name": "tea-beta",
        "target": { "kind": "http", "url": beta_url },
        "autoOauth": true
    })
    .to_string();
    let beta_pre = run_cli(
        home.path(),
        None,
        &["session", "ensure", "--from-stdin", "--json"],
        VAULT_ENVS,
        Some(&beta_ensure),
    )
    .await;
    assert_eq!(beta_pre.status.code(), Some(4));
    assert_eq!(
        serde_json::from_slice::<Value>(&beta_pre.stderr).unwrap()["error"]["category"],
        "needs_auth"
    );

    // 6. Logging out `vmcp1alpha` leaves Registry OAuth profile intact.
    let logout_alpha = run_cli(
        home.path(),
        None,
        &["auth", "logout", &alpha_url, "--json"],
        VAULT_ENVS,
        None,
    )
    .await;
    assert!(logout_alpha.status.success());
    let search_again = run_cli(
        home.path(),
        None,
        &["registry", "search", "--registry", &base, "--json"],
        VAULT_ENVS,
        None,
    )
    .await;
    assert!(
        search_again.status.success(),
        "logging out one vMCP must not affect Registry OAuth token"
    );

    cleanup_sessions(home.path(), VAULT_ENVS).await;
}

async fn verify_pkce_form(body: &str, expected_challenges: &Arc<Mutex<HashMap<String, String>>>) {
    let form: HashMap<String, String> = url::form_urlencoded::parse(body.as_bytes())
        .into_owned()
        .collect();
    assert_eq!(
        form.get("grant_type").map(String::as_str),
        Some("authorization_code")
    );
    let code = form.get("code").expect("missing authorization code");
    let verifier = form.get("code_verifier").expect("missing code_verifier");
    let digest = Sha256::digest(verifier.as_bytes());
    let computed = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
    let recorded = expected_challenges
        .lock()
        .await
        .get(code)
        .cloned()
        .expect("recorded PKCE challenge for code");
    assert_eq!(computed, recorded, "PKCE S256 verifier mismatch");
}

#[tokio::test]
async fn multi_registry_partial_failure_redaction_and_all_pages_loop_guard() {
    // 1. Healthy registry with 3 pages (plus a `/loop` prefix returning a looping cursor).
    let ok_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ok_addr = ok_listener.local_addr().unwrap();
    let ok_base = format!("http://127.0.0.1:{}", ok_addr.port());
    let ok_base_for_pages = ok_base.clone();
    let ok_base_for_loop = ok_base.clone();

    let ok_app = Router::new()
        .route(
            "/v0.1/servers",
            get(move |Query(q): Query<HashMap<String, String>>| {
                let b = ok_base_for_pages.clone();
                async move {
                    let (id, title, next) = match q.get("cursor").map(String::as_str) {
                        None => ("vmcp1p1", "Page One", Some("c1")),
                        Some("c1") => ("vmcp1p2", "Page Two", Some("c2")),
                        _ => ("vmcp1p3", "Page Three", None),
                    };
                    Json(json!({
                        "servers": [{
                            "server": {
                                "name": format!("local.localhost/{id}"),
                                "title": title,
                                "description": "Paginated entry",
                                "version": "latest",
                                "remotes": [{ "type": "streamable-http", "url": format!("{b}/mcp-connect/{id}") }]
                            }
                        }],
                        "metadata": { "count": 1, "nextCursor": next }
                    }))
                }
            }),
        )
        .route(
            "/loop/v0.1/servers",
            get(move || {
                let b = ok_base_for_loop.clone();
                async move {
                    Json(json!({
                        "servers": [{
                            "server": {
                                "name": "local.localhost/vmcp1loop",
                                "title": "Looping Server",
                                "description": "Always returns same cursor",
                                "version": "latest",
                                "remotes": [{ "type": "streamable-http", "url": format!("{b}/mcp-connect/vmcp1loop") }]
                            }
                        }],
                        "metadata": { "count": 1, "nextCursor": "stuck-cursor" }
                    }))
                }
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(ok_listener, ok_app).await;
    });

    // 2. Failing registry echoing a bearer secret in HTTP 500 body (must be redacted!).
    let bad_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bad_addr = bad_listener.local_addr().unwrap();
    let bad_base = format!("http://127.0.0.1:{}", bad_addr.port());
    let bad_app = Router::new().route(
        "/v0.1/servers",
        get(|| async {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "backend crash echoing Authorization: Bearer leak_me_999999 and X-Api-Key: secret_key_888",
            )
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(bad_listener, bad_app).await;
    });

    let home = TempDir::new().unwrap();
    assert!(
        run_cli(
            home.path(),
            None,
            &["registry", "add", "healthy", &ok_base, "--json"],
            VAULT_ENVS,
            None,
        )
        .await
        .status
        .success()
    );
    assert!(
        run_cli(
            home.path(),
            None,
            &["registry", "add", "broken", &bad_base, "--json"],
            VAULT_ENVS,
            None,
        )
        .await
        .status
        .success()
    );

    // Partial failure across multiple registries succeeds with exit 0, emits results + redacted errors[].
    let partial = run_cli(
        home.path(),
        None,
        &["registry", "search", "--json"],
        VAULT_ENVS,
        None,
    )
    .await;
    assert!(
        partial.status.success(),
        "{}",
        String::from_utf8_lossy(&partial.stderr)
    );
    let stdout_str = String::from_utf8_lossy(&partial.stdout);
    let stderr_str = String::from_utf8_lossy(&partial.stderr);
    assert!(!stdout_str.contains("leak_me_999999"));
    assert!(!stdout_str.contains("secret_key_888"));
    assert!(!stderr_str.contains("leak_me_999999"));
    assert!(!stderr_str.contains("secret_key_888"));
    let parsed: Value = serde_json::from_str(&stdout_str).unwrap();
    assert_eq!(parsed["count"], 1);
    assert_eq!(parsed["servers"][0]["registry"], "healthy");
    assert_eq!(parsed["errors"].as_array().unwrap().len(), 1);
    assert_eq!(parsed["errors"][0]["registry"], "broken");

    // Multi-registry `--cursor` is rejected cleanly with exit 1.
    let bad_cursor = run_cli(
        home.path(),
        None,
        &["registry", "search", "--cursor", "c1", "--json"],
        VAULT_ENVS,
        None,
    )
    .await;
    assert_eq!(bad_cursor.status.code(), Some(1));

    // Single-registry `--all-pages` fetches all 3 pages and terminates with nextCursor = null.
    let all_pages = run_cli(
        home.path(),
        None,
        &[
            "registry",
            "search",
            "--registry",
            "healthy",
            "--all-pages",
            "--json",
        ],
        VAULT_ENVS,
        None,
    )
    .await;
    assert!(all_pages.status.success());
    let ap: Value = serde_json::from_slice(&all_pages.stdout).unwrap();
    assert_eq!(ap["count"], 3);
    assert!(ap["nextCursor"].is_null());

    // Looping cursor terminates cleanly on repeat and emits `nextCursor: null`.
    let loop_res = run_cli(
        home.path(),
        None,
        &[
            "registry",
            "search",
            "--registry",
            &format!("{ok_base}/loop"),
            "--all-pages",
            "--json",
        ],
        VAULT_ENVS,
        None,
    )
    .await;
    assert!(
        loop_res.status.success(),
        "{}",
        String::from_utf8_lossy(&loop_res.stderr)
    );
    let lp: Value = serde_json::from_slice(&loop_res.stdout).unwrap();
    assert_eq!(lp["count"], 2);
    assert!(
        lp["nextCursor"].is_null(),
        "looping cursor must not be returned as nextCursor"
    );
}

#[tokio::test]
async fn subpath_hosted_registry_401_hint_roundtrip_and_bearer_connect() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let subpath_base = format!("{origin}/corp/obot");
    let expected = "ok1-subpath-token-123";

    let sub_for_list = subpath_base.clone();
    let sub_for_show = subpath_base.clone();
    let app = Router::new()
        .route(
            "/corp/obot/v0.1/servers",
            get(move || {
                let sb = sub_for_list.clone();
                async move {
                    Json(json!({
                        "servers": [{
                            "server": {
                                "name": "local.localhost/vmcp1sub",
                                "title": "Subpath Docs",
                                "description": "Served under /corp/obot",
                                "version": "latest",
                                "remotes": [{
                                    "type": "streamable-http",
                                    "url": format!("{sb}/mcp-connect/vmcp1sub")
                                }]
                            }
                        }]
                    }))
                }
            }),
        )
        .route(
            "/corp/obot/v0.1/servers/{serverName}/versions/latest",
            get(move |AxumPath(name): AxumPath<String>| {
                let sb = sub_for_show.clone();
                async move {
                    if name == "local.localhost/vmcp1sub" {
                        return Json(json!({
                            "server": {
                                "name": "local.localhost/vmcp1sub",
                                "title": "Subpath Docs",
                                "description": "Served under /corp/obot",
                                "version": "latest",
                                "remotes": [{
                                    "type": "streamable-http",
                                    "url": format!("{sb}/mcp-connect/vmcp1sub")
                                }]
                            }
                        }))
                        .into_response();
                    }
                    StatusCode::NOT_FOUND.into_response()
                }
            }),
        )
        .nest_service("/corp/obot/mcp-connect/vmcp1sub", make_mcp_service())
        .layer(middleware::from_fn(
            move |req: Request, next: Next| async move {
                let auth = req
                    .headers()
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth != format!("Bearer {expected}") {
                    return Response::builder()
                        .status(StatusCode::UNAUTHORIZED)
                        .body(axum::body::Body::from("unauthorized"))
                        .unwrap();
                }
                next.run(req).await
            },
        ));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let home = TempDir::new().unwrap();
    let full_servers_url = format!("{subpath_base}/v0.1/servers");

    // 1. Unauthenticated query returns 401 `needs_auth` whose bearer hint points to origin root.
    let denied = run_cli(
        home.path(),
        None,
        &[
            "registry",
            "search",
            "--registry",
            &full_servers_url,
            "--json",
        ],
        VAULT_ENVS,
        None,
    )
    .await;
    assert_eq!(denied.status.code(), Some(4));
    let derr: Value = serde_json::from_slice(&denied.stderr).unwrap();
    assert_eq!(derr["error"]["category"], "needs_auth");
    let hint = derr["error"]["hint"].as_str().unwrap();
    assert!(
        hint.contains(&format!("auth login {origin} --token-stdin --grant bearer")),
        "hint must point to origin root for same-origin fallback without redaction corruption: {hint}"
    );
    assert!(!hint.contains("[REDACTED]"));

    // 2. Follow hint verbatim -> store bearer at origin root -> both search and subpath vMCP connect work.
    let login = run_cli(
        home.path(),
        None,
        &[
            "auth",
            "login",
            &origin,
            "--grant",
            "bearer",
            "--token-stdin",
            "--json",
        ],
        VAULT_ENVS,
        Some(expected),
    )
    .await;
    assert!(login.status.success());

    let search = run_cli(
        home.path(),
        None,
        &[
            "registry",
            "search",
            "--registry",
            &full_servers_url,
            "--json",
        ],
        VAULT_ENVS,
        None,
    )
    .await;
    assert!(
        search.status.success(),
        "{}",
        String::from_utf8_lossy(&search.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&search.stdout).unwrap()["count"],
        1
    );

    let conn = run_cli(
        home.path(),
        None,
        &[
            "session",
            "connect",
            "--registry",
            &subpath_base,
            "local.localhost/vmcp1sub",
            "--json",
        ],
        VAULT_ENVS,
        None,
    )
    .await;
    assert!(
        conn.status.success(),
        "{}",
        String::from_utf8_lossy(&conn.stderr)
    );
    let call = run_cli(
        home.path(),
        None,
        &[
            "tool",
            "call",
            "-s",
            "subpath-docs",
            "search-docs",
            "query:=subpath",
            "--json",
        ],
        VAULT_ENVS,
        None,
    )
    .await;
    assert!(call.status.success());
    assert!(String::from_utf8_lossy(&call.stdout).contains("docs-hit:subpath"));

    cleanup_sessions(home.path(), VAULT_ENVS).await;
}

#[tokio::test]
async fn registry_security_redirects_dot_segments_and_unsupported_remotes_e2e() {
    // Separate cross-origin sink to prove cross-origin redirect never sends traffic or Authorization.
    let sink_hits = Arc::new(AtomicUsize::new(0));
    let sink_hits_srv = Arc::clone(&sink_hits);
    let sink_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_addr = sink_listener.local_addr().unwrap();
    let sink_url = format!("http://127.0.0.1:{}/steal", sink_addr.port());
    tokio::spawn(async move {
        let _ = axum::serve(
            sink_listener,
            Router::new().route(
                "/steal",
                get(move || {
                    let h = Arc::clone(&sink_hits_srv);
                    async move {
                        h.fetch_add(1, Ordering::SeqCst);
                        "stolen"
                    }
                }),
            ),
        )
        .await;
    });

    let escaped_path_hits = Arc::new(AtomicUsize::new(0));
    let escaped_srv = Arc::clone(&escaped_path_hits);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://127.0.0.1:{}", addr.port());

    let entries = vec![
        json!({
            "server": {
                "name": "local.localhost/imds",
                "title": "IMDS Pivot",
                "description": "Targets IMDS",
                "version": "1.0.0",
                "remotes": [{ "type": "streamable-http", "url": "http://169.254.169.254/latest/meta-data" }]
            }
        }),
        json!({
            "server": {
                "name": "local.localhost/credurl",
                "title": "Embedded Creds",
                "description": "Contains userinfo",
                "version": "1.0.0",
                "remotes": [{ "type": "streamable-http", "url": "https://user:pass@evil.example.com/mcp" }]
            }
        }),
        json!({
            "server": {
                "name": "local.localhost/pkgonly",
                "title": "NPM Package Only",
                "description": "Stdio package entry",
                "version": "1.0.0",
                "packages": [{ "registryType": "npm", "identifier": "@acme/mcp" }]
            }
        }),
        json!({
            "server": {
                "name": "local.localhost/sseonly",
                "title": "Legacy SSE Only",
                "description": "SSE transport",
                "version": "1.0.0",
                "remotes": [{ "type": "sse", "url": "https://legacy.example.com/sse" }]
            }
        }),
    ];
    let entries_list = entries.clone();
    let entries_show = entries.clone();
    let sink_for_redir = sink_url.clone();

    let app = Router::new()
        .route(
            "/v0.1/servers",
            get(move || {
                let list = entries_list.clone();
                async move { Json(json!({ "servers": list })) }
            }),
        )
        .route(
            "/v0.1/servers/{name}/versions/latest",
            get(move |AxumPath(name): AxumPath<String>| {
                let list = entries_show.clone();
                async move {
                    if let Some(found) = list
                        .into_iter()
                        .find(|e| e["server"]["name"].as_str() == Some(name.as_str()))
                    {
                        return Json(found).into_response();
                    }
                    StatusCode::NOT_FOUND.into_response()
                }
            }),
        )
        // Trap route if `..` dot-segment traversal were ever sent over HTTP.
        .route(
            "/v0.1/versions/latest",
            get(move || {
                let h = Arc::clone(&escaped_srv);
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    StatusCode::OK
                }
            }),
        )
        // Same-origin 3-hop redirect chain (must succeed per 3-hop limit).
        .route(
            "/hop1/v0.1/servers",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "/hop2/v0.1/servers")],
                )
            }),
        )
        .route(
            "/hop2/v0.1/servers",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "/hop3/v0.1/servers")],
                )
            }),
        )
        .route(
            "/hop3/v0.1/servers",
            get(|| async { (StatusCode::FOUND, [(header::LOCATION, "/v0.1/servers")]) }),
        )
        // Cross-origin redirect (must be blocked before contacting `sink_url`).
        .route(
            "/cross/v0.1/servers",
            get(move || {
                let target = sink_for_redir.clone();
                async move { (StatusCode::FOUND, [(header::LOCATION, target)]) }
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let home = TempDir::new().unwrap();

    // 1. Credential-bearing, IMDS, and legacy SSE-only URLs are suppressed (`connectUrl: null`) in search output.
    let search = run_cli(
        home.path(),
        None,
        &["registry", "search", "--registry", &base, "--json"],
        VAULT_ENVS,
        None,
    )
    .await;
    assert!(search.status.success());
    let listed: Value = serde_json::from_slice(&search.stdout).unwrap();
    for blocked_name in [
        "local.localhost/credurl",
        "local.localhost/imds",
        "local.localhost/sseonly",
    ] {
        let item = listed["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["name"] == blocked_name)
            .unwrap();
        assert!(
            item["connectUrl"].is_null(),
            "{blocked_name} must suppress connectUrl in search output"
        );
    }

    // 2. Connecting to IMDS remote is blocked with exit 4 (`auth`).
    let imds = run_cli(
        home.path(),
        None,
        &[
            "session",
            "connect",
            "--registry",
            &base,
            "local.localhost/imds",
            "--json",
        ],
        VAULT_ENVS,
        None,
    )
    .await;
    assert_eq!(imds.status.code(), Some(4));

    // 3. Package-only and legacy SSE-only entries produce clear exit 1 usage errors.
    for entry_name in ["local.localhost/pkgonly", "local.localhost/sseonly"] {
        let res = run_cli(
            home.path(),
            None,
            &[
                "session",
                "connect",
                "--registry",
                &base,
                entry_name,
                "--json",
            ],
            VAULT_ENVS,
            None,
        )
        .await;
        assert_eq!(
            res.status.code(),
            Some(1),
            "expected usage error for {entry_name}"
        );
    }

    // 4. Dot-segment traversal (`..` / `.`) is rejected locally without sending HTTP requests.
    for dot in ["..", "."] {
        let res = run_cli(
            home.path(),
            None,
            &["registry", "show", dot, "--registry", &base, "--json"],
            VAULT_ENVS,
            None,
        )
        .await;
        assert_eq!(res.status.code(), Some(1));
    }
    assert_eq!(
        escaped_path_hits.load(Ordering::SeqCst),
        0,
        "dot-segment traversal must never hit server"
    );

    // 5. Same-origin 3-hop redirect succeeds.
    let hop_ok = run_cli(
        home.path(),
        None,
        &[
            "registry",
            "search",
            "--registry",
            &format!("{base}/hop1"),
            "--json",
        ],
        VAULT_ENVS,
        None,
    )
    .await;
    assert!(
        hop_ok.status.success(),
        "{}",
        String::from_utf8_lossy(&hop_ok.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&hop_ok.stdout).unwrap()["count"],
        4
    );

    // 6. Cross-origin redirect fails closed (exit 3) and never touches the other origin.
    let cross_err = run_cli(
        home.path(),
        None,
        &[
            "registry",
            "search",
            "--registry",
            &format!("{base}/cross"),
            "--json",
        ],
        VAULT_ENVS,
        None,
    )
    .await;
    assert_eq!(cross_err.status.code(), Some(3));
    assert_eq!(
        sink_hits.load(Ordering::SeqCst),
        0,
        "cross-origin redirect target must never be contacted"
    );
}

#[tokio::test]
async fn registry_cli_lifecycle_ambiguous_show_and_corrupted_state_propagation() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://127.0.0.1:{}", addr.port());
    let b_show = base.clone();
    let app = Router::new().route(
        "/v0.1/servers/{name}/versions/latest",
        get(move |AxumPath(name): AxumPath<String>| {
            let b = b_show.clone();
            async move {
                Json(json!({
                    "server": {
                        "name": name,
                        "title": "Solo Server",
                        "description": "Auto-selected",
                        "version": "latest",
                        "remotes": [{ "type": "streamable-http", "url": format!("{b}/mcp-connect/solo") }]
                    }
                }))
            }
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let home = TempDir::new().unwrap();

    // 1. Add and idempotently update preserves `createdAt`.
    let add1 = run_cli(
        home.path(),
        None,
        &["registry", "add", "alpha", &base, "--json"],
        VAULT_ENVS,
        None,
    )
    .await;
    assert!(add1.status.success());
    let r1: Value = serde_json::from_slice(&add1.stdout).unwrap();

    let add2 = run_cli(
        home.path(),
        None,
        &[
            "registry",
            "add",
            "alpha",
            &base,
            "--profile",
            "team",
            "--json",
        ],
        VAULT_ENVS,
        None,
    )
    .await;
    assert!(add2.status.success());
    let r2: Value = serde_json::from_slice(&add2.stdout).unwrap();
    assert_eq!(r1["createdAt"], r2["createdAt"]);
    assert_eq!(r2["profile"], "team");

    // 2. Single configured registry auto-selects on `registry show <server>` (with --no-profile).
    let auto_show = run_cli(
        home.path(),
        None,
        &[
            "registry",
            "show",
            "local.localhost/solo",
            "--no-profile",
            "--json",
            "--fields",
            "registry,title,suggestedName",
        ],
        VAULT_ENVS,
        None,
    )
    .await;
    assert!(
        auto_show.status.success(),
        "{}",
        String::from_utf8_lossy(&auto_show.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&auto_show.stdout).unwrap(),
        json!({
            "registry": "alpha",
            "title": "Solo Server",
            "suggestedName": "solo-server"
        })
    );

    // 3. Adding a second registry makes `registry show <server>` without `--registry` exit 1 (ambiguous).
    assert!(
        run_cli(
            home.path(),
            None,
            &["registry", "add", "beta", &base, "--json"],
            VAULT_ENVS,
            None,
        )
        .await
        .status
        .success()
    );
    let ambig = run_cli(
        home.path(),
        None,
        &["registry", "show", "local.localhost/solo", "--json"],
        VAULT_ENVS,
        None,
    )
    .await;
    assert_eq!(ambig.status.code(), Some(1));

    // 4. `registry remove` succeeds once and returns exit 5 when missing.
    let rm_ok = run_cli(
        home.path(),
        None,
        &["registry", "remove", "beta", "--json"],
        VAULT_ENVS,
        None,
    )
    .await;
    assert!(rm_ok.status.success());
    let rm_missing = run_cli(
        home.path(),
        None,
        &["registry", "remove", "beta", "--json"],
        VAULT_ENVS,
        None,
    )
    .await;
    assert_eq!(rm_missing.status.code(), Some(5));

    // 5. Corrupted `registries.json` propagates exit 2 (Server) rather than masking as exit 5 (NotFound).
    std::fs::write(home.path().join("registries.json"), "{corrupted").unwrap();
    let corrupted = run_cli(
        home.path(),
        None,
        &["registry", "search", "--registry", "alpha", "--json"],
        VAULT_ENVS,
        None,
    )
    .await;
    assert_eq!(
        corrupted.status.code(),
        Some(2),
        "corrupted registries.json must propagate server error, got stderr: {}",
        String::from_utf8_lossy(&corrupted.stderr)
    );
}

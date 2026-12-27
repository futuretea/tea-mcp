#[allow(dead_code)]
mod common;

use std::process::Stdio;
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::{any, get, post};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use url::Url;

const TEST_ENVS: &[(&str, &str)] = &[
    ("TEA_MCP_CREDENTIAL_STORE", "encrypted-file"),
    ("TEA_MCP_STORE_PASSPHRASE", "ensure-attach-test-pass"),
];

fn spawn_attach_stdio(home: &std::path::Path, session: &str) -> tokio::process::Child {
    tokio::process::Command::new(env!("CARGO_BIN_EXE_tea-mcp"))
        .args(["session", "attach", session, "--stdio"])
        .env("TEA_MCP_HOME", home)
        .env_remove("TEA_MCP_SESSION")
        .env_remove("TEA_MCP_JSON")
        .env_remove("TEA_MCP_FORCE_KEYCHAIN_UNAVAILABLE")
        .env("TEA_MCP_CREDENTIAL_STORE", "encrypted-file")
        .env("TEA_MCP_STORE_PASSPHRASE", "ensure-attach-test-pass")
        .env("NO_COLOR", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn session attach")
}

async fn send_jsonrpc(
    stdin: &mut tokio::process::ChildStdin,
    stdout: &mut BufReader<tokio::process::ChildStdout>,
    payload: &Value,
) -> Value {
    stdin
        .write_all(format!("{payload}\n").as_bytes())
        .await
        .unwrap();
    stdin.flush().await.unwrap();
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(10), stdout.read_line(&mut line))
        .await
        .expect("jsonrpc response timeout")
        .unwrap();
    serde_json::from_str(line.trim()).expect("valid jsonrpc line")
}

#[tokio::test]
async fn session_ensure_attach_reuse_redaction_drift_secrets_and_non_replay() {
    let srv = common::spawn_mcp_server(true, None, Some("boom-secret-leak-999".to_string())).await;
    let home = TempDir::new().unwrap();

    // 1. Cold connect WITHOUT static headers (tests P0 regex redaction when secrets list is empty!)
    let base_payload = json!({
        "name": "unified-http",
        "target": { "kind": "http", "url": srv.url },
        "autoOauth": false
    })
    .to_string();

    let out1 = common::run_cli(
        home.path(),
        None,
        &["session", "ensure", "--from-stdin", "--json"],
        TEST_ENVS,
        Some(&base_payload),
    )
    .await;
    assert!(
        out1.status.success(),
        "ensure cold connect failed: stderr={}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let j1: Value = serde_json::from_slice(&out1.stdout).expect("json stdout");
    assert_eq!(j1["status"], "connected");
    assert_eq!(j1["name"], "unified-http");

    // 2. Identical config reuses existing live bridge
    let out2 = common::run_cli(
        home.path(),
        None,
        &["session", "ensure", "--from-stdin", "--json"],
        TEST_ENVS,
        Some(&base_payload),
    )
    .await;
    assert!(out2.status.success());
    let j2: Value = serde_json::from_slice(&out2.stdout).expect("json stdout");
    assert_eq!(j2["status"], "reused");

    // 3. Attach via standard MCP stdio JSON-RPC 2.0 and verify round-trip + regex redaction + clean EOF
    let mut attach = spawn_attach_stdio(home.path(), "unified-http");
    let mut stdin = attach.stdin.take().unwrap();
    let mut stdout = BufReader::new(attach.stdout.take().unwrap());

    let init_resp = send_jsonrpc(
        &mut stdin,
        &mut stdout,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "tea-test", "version": "0.1.0" }
            }
        }),
    )
    .await;
    assert_eq!(init_resp["id"], 1);
    assert!(init_resp["result"]["capabilities"]["tools"].is_object());
    // resources.subscribe must not be falsely advertised while unimplemented
    assert!(init_resp["result"]["capabilities"]["resources"]["subscribe"].is_null());

    let initialized = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
    stdin
        .write_all(format!("{initialized}\n").as_bytes())
        .await
        .unwrap();

    let list_resp = send_jsonrpc(
        &mut stdin,
        &mut stdout,
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    )
    .await;
    let tools = list_resp["result"]["tools"]
        .as_array()
        .expect("tools array");
    assert!(tools.iter().any(|t| t["name"] == "search-docs"));

    // P0 regression: Bearer token in response MUST be redacted even when static state.secrets is empty
    let bearer_tok = "raw-unregistered-bearer-98765";
    let call_resp = send_jsonrpc(
        &mut stdin,
        &mut stdout,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "search-docs", "arguments": { "query": format!("Authorization: Bearer {bearer_tok}") } }
        }),
    )
    .await;
    let text = call_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        !text.contains(bearer_tok),
        "IPC boundary must regex-redact Bearer tokens even with empty static secrets: {text}"
    );
    assert!(
        text.contains("[REDACTED]"),
        "expected redaction marker: {text}"
    );

    // Closing stdin exits attach cleanly WITHOUT stopping detached bridge (and bridge reaps SubscribeEvents task)
    drop(stdin);
    let attach_status = tokio::time::timeout(Duration::from_secs(10), attach.wait())
        .await
        .expect("attach exit timeout")
        .unwrap();
    assert!(attach_status.success(), "attach should exit 0 on EOF");

    let ping_out = common::run_cli(
        home.path(),
        None,
        &["session", "ping", "unified-http", "--json"],
        TEST_ENVS,
        None,
    )
    .await;
    assert!(
        ping_out.status.success(),
        "detached bridge must stay alive after attach EOF: {}",
        String::from_utf8_lossy(&ping_out.stderr)
    );

    // 4. Secret lifecycle on config drift (P1 #4):
    // 4a. Drift to session WITH secret header -> sessions.json stores only 64-char SHA-256 fingerprint & no plaintext secret
    let header_secret = "header-secret-token-777";
    let with_secret_payload = json!({
        "name": "unified-http",
        "target": { "kind": "http", "url": srv.url },
        "headers": { "X-Custom-Secret": header_secret },
        "autoOauth": false
    })
    .to_string();
    let out_secret = common::run_cli(
        home.path(),
        None,
        &["session", "ensure", "--from-stdin", "--json"],
        TEST_ENVS,
        Some(&with_secret_payload),
    )
    .await;
    assert!(out_secret.status.success());
    let sessions_raw = std::fs::read_to_string(home.path().join("sessions.json")).unwrap();
    assert!(!sessions_raw.contains(header_secret));
    let sessions_val: Value = serde_json::from_str(&sessions_raw).unwrap();
    assert_eq!(
        sessions_val["sessions"]["unified-http"]["has_session_secrets"],
        true
    );
    let fp = sessions_val["sessions"]["unified-http"]["config_fingerprint"]
        .as_str()
        .unwrap();
    assert_eq!(fp.len(), 64);

    // 4b. Failed drift (unreachable port) MUST NOT wipe the live session's stored secret
    let bad_drift_payload = json!({
        "name": "unified-http",
        "target": { "kind": "http", "url": "http://127.0.0.1:1/unreachable" },
        "headers": { "X-Custom-Secret": "new-bad-secret" },
        "timeoutSecs": 2,
        "autoOauth": false
    })
    .to_string();
    let out_bad = common::run_cli(
        home.path(),
        None,
        &["session", "ensure", "--from-stdin", "--json"],
        TEST_ENVS,
        Some(&bad_drift_payload),
    )
    .await;
    assert!(!out_bad.status.success());
    // Restarting the existing session succeeds because prior stored secret was restored, not deleted
    let restart_out = common::run_cli(
        home.path(),
        None,
        &["session", "restart", "unified-http", "--json"],
        TEST_ENVS,
        None,
    )
    .await;
    assert!(
        restart_out.status.success(),
        "prior session secrets must survive failed drift: {}",
        String::from_utf8_lossy(&restart_out.stderr)
    );

    // 4c. Secret-clearing drift removes orphaned vault entry and marks has_session_secrets == false
    let out_clear = common::run_cli(
        home.path(),
        None,
        &["session", "ensure", "--from-stdin", "--json"],
        TEST_ENVS,
        Some(&base_payload),
    )
    .await;
    assert!(out_clear.status.success());
    let sessions_cleared: Value =
        serde_json::from_str(&std::fs::read_to_string(home.path().join("sessions.json")).unwrap())
            .unwrap();
    assert_eq!(
        sessions_cleared["sessions"]["unified-http"]["has_session_secrets"],
        false
    );

    // 5. Close session and verify attached CallTool does NOT replay (`idempotent = false`)
    let mut attach2 = spawn_attach_stdio(home.path(), "unified-http");
    let mut stdin2 = attach2.stdin.take().unwrap();
    let mut stdout2 = BufReader::new(attach2.stdout.take().unwrap());
    let _ = send_jsonrpc(
        &mut stdin2,
        &mut stdout2,
        &json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "tea-test", "version": "0.1.0" }
            }
        }),
    )
    .await;
    stdin2
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .await
        .unwrap();

    // Stop the bridge while attach2 is connected
    let close = common::run_cli(
        home.path(),
        None,
        &["session", "close", "unified-http"],
        TEST_ENVS,
        None,
    )
    .await;
    assert!(close.status.success());

    let before_calls = srv
        .create_item_calls
        .load(std::sync::atomic::Ordering::SeqCst);
    let call_after_close = send_jsonrpc(
        &mut stdin2,
        &mut stdout2,
        &json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": { "name": "create-item", "arguments": { "title": "must-not-replay" } }
        }),
    )
    .await;
    assert!(
        call_after_close.get("error").is_some(),
        "CallTool on closed bridge must fail instead of auto-respawning: {call_after_close}"
    );
    assert_eq!(
        srv.create_item_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        before_calls
    );
    drop(stdin2);
    let _ = tokio::time::timeout(Duration::from_secs(5), attach2.wait()).await;
}

#[tokio::test]
async fn session_ensure_distinguishes_http_401_needs_auth_from_local_keychain_error() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().fallback(any(|| async {
        (
            StatusCode::UNAUTHORIZED,
            [(
                axum::http::header::WWW_AUTHENTICATE,
                "Bearer realm=\"test\"",
            )],
            "unauthorized",
        )
    }));
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let home = TempDir::new().unwrap();
    let payload = json!({
        "name": "oauth-srv",
        "target": { "kind": "http", "url": format!("http://{addr}/mcp") },
        "profile": "default",
        "autoOauth": true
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
    server.abort();

    assert_eq!(out.status.code(), Some(4));
    assert!(out.stdout.is_empty());
    let err_json: Value = serde_json::from_slice(&out.stderr).expect("structured stderr json");
    assert_eq!(err_json["error"]["category"], "needs_auth");

    // P1 #5 regression: keychain unavailable with a static header must NOT be rewritten to needs_auth
    let kc_home = TempDir::new().unwrap();
    let header_payload = json!({
        "name": "kc-srv",
        "target": { "kind": "http", "url": format!("http://{addr}/mcp") },
        "headers": { "X-Api-Key": "abc" },
        "autoOauth": true
    })
    .to_string();
    let kc_out = common::run_cli(
        kc_home.path(),
        None,
        &["session", "ensure", "--from-stdin", "--json"],
        &[
            ("TEA_MCP_CREDENTIAL_STORE", "keychain"),
            ("TEA_MCP_FORCE_KEYCHAIN_UNAVAILABLE", "1"),
        ],
        Some(&header_payload),
    )
    .await;
    assert_eq!(kc_out.status.code(), Some(4));
    let kc_json: Value = serde_json::from_slice(&kc_out.stderr).expect("structured stderr json");
    assert_ne!(
        kc_json["error"]["category"], "needs_auth",
        "local keychain failure must not be misclassified as needs_auth: {kc_json}"
    );
}

#[tokio::test]
async fn mediated_oauth_login_exits_cleanly_on_loopback_callback_with_open_stdin() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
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
                        "registration_endpoint": format!("{b}/register"),
                        "grant_types_supported": ["authorization_code", "refresh_token"],
                        "response_types_supported": ["code"],
                        "code_challenge_methods_supported": ["S256"]
                    }))
                }
            }),
        )
        .route(
            "/register",
            post(|axum::Json(body): axum::Json<Value>| async move {
                (
                    StatusCode::CREATED,
                    axum::Json(json!({
                        "client_id": "mediated-test-client",
                        "redirect_uris": body["redirect_uris"],
                        "grant_types": ["authorization_code", "refresh_token"],
                        "response_types": ["code"],
                        "token_endpoint_auth_method": "none"
                    })),
                )
            }),
        )
        .route(
            "/token",
            post(|| async {
                axum::Json(json!({
                    "access_token": "mediated-access-tok",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "refresh_token": "mediated-refresh-tok"
                }))
            }),
        );
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let home = TempDir::new().unwrap();
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_tea-mcp"))
        .args([
            "auth",
            "login",
            &format!("{base}/mcp"),
            "--progress-jsonl",
            "--redirect-url-stdin",
            "--no-open",
        ])
        .env("TEA_MCP_HOME", home.path())
        .env_remove("CI")
        .env("TEA_MCP_CREDENTIAL_STORE", "encrypted-file")
        .env("TEA_MCP_STORE_PASSPHRASE", "mediated-oauth-pass")
        .env("NO_COLOR", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn auth login");

    // Deliberately keep `_stdin_kept_open` alive (never write or close) to reproduce P1 #1!
    let _stdin_kept_open = child.stdin.take().unwrap();
    let mut stderr = BufReader::new(child.stderr.take().unwrap());

    let mut auth_url = None;
    let mut stderr_lines = Vec::new();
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
        stderr_lines.push(line.trim().to_string());
        if let Ok(v) = serde_json::from_str::<Value>(line.trim())
            && v["event"] == "authorization_url"
        {
            auth_url = v["url"].as_str().map(str::to_string);
            break;
        }
    }
    let auth_url = auth_url.unwrap_or_else(|| {
        panic!(
            "must emit authorization_url JSONL progress event on stderr; got: {:?}",
            stderr_lines
        )
    });
    let parsed = Url::parse(&auth_url).expect("valid auth url");
    let mut redirect_uri = None;
    let mut state = None;
    for (k, v) in parsed.query_pairs() {
        if k == "redirect_uri" {
            redirect_uri = Some(v.into_owned());
        } else if k == "state" {
            state = Some(v.into_owned());
        }
    }
    let callback_url = format!(
        "{}?code=test-auth-code&state={}",
        redirect_uri.expect("redirect_uri"),
        state.expect("state")
    );
    let resp = reqwest::get(&callback_url)
        .await
        .expect("hit loopback callback");
    assert!(resp.status().is_success());

    // Process MUST exit promptly even while `_stdin_kept_open` is still open!
    let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .expect("mediated auth login deadlocked on open stdin after loopback callback!")
        .unwrap();
    srv.abort();
    assert!(status.success(), "mediated auth login should exit 0");
}

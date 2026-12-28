mod common;
#[path = "e2e_cli/discovery.rs"]
mod discovery;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::{
    cleanup_sessions, force_kill_bridge_and_wait, run_cli, spawn_mcp_server, spawn_oauth_mcp_server,
};
use serde_json::Value;
use tea_mcp::paths::AppPaths;
use tea_mcp::storage::sessions::{SessionStore, is_bridge_alive};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn s1_agent_progressive_discovery_and_tool_call() {
    let srv = spawn_mcp_server(true, None, None).await;
    let home = TempDir::new().unwrap();

    // 1. --help
    let help = run_cli(home.path(), None, &["--help"], &[], None).await;
    assert_eq!(help.status.code(), Some(0));

    // 2. connect demo
    let conn = run_cli(
        home.path(),
        None,
        &["session", "connect", &srv.url, "--name", "demo", "--json"],
        &[],
        None,
    )
    .await;
    assert_eq!(
        conn.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&conn.stderr)
    );
    let conn_json: Value = serde_json::from_slice(&conn.stdout).unwrap();
    assert_eq!(conn_json["name"], "demo");
    assert_eq!(conn_json["toolCount"], 4);
    assert_eq!(
        conn_json["capabilities"],
        conn_json["serverInfo"]["capabilities"]
    );
    assert_eq!(srv.catalog.tool_lists.load(Ordering::SeqCst), 1);

    // 3. grep "search" --json --fields session,tools
    let grep = run_cli(
        home.path(),
        None,
        &["grep", "search", "--json", "--fields", "session,tools"],
        &[],
        None,
    )
    .await;
    assert_eq!(grep.status.code(), Some(0));
    let grep_json: Value = serde_json::from_slice(&grep.stdout).unwrap();
    let arr = grep_json.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["session"], "demo");
    assert!(
        arr[0].get("resources").is_none(),
        "--fields must project strictly"
    );
    assert_eq!(arr[0]["tools"][0]["name"], "search-docs");
    assert_eq!(
        arr[0]["tools"],
        serde_json::json!([{"name": "search-docs", "description": "Search documentation"}])
    );

    // Matches can span adjacent fields; resources include the URI before the name.
    let mixed = run_cli(
        home.path(),
        None,
        &[
            "grep",
            "-E",
            "^search-docs Search|^file:///readme[.]txt readme |^greet Greet",
            "--json",
        ],
        &[],
        None,
    )
    .await;
    assert_eq!(mixed.status.code(), Some(0));
    let mixed: Value = serde_json::from_slice(&mixed.stdout).unwrap();
    assert_eq!(mixed[0]["tools"], arr[0]["tools"]);
    assert_eq!(mixed[0]["resources"][0]["uri"], "file:///readme.txt");
    assert_eq!(mixed[0]["prompts"][0]["description"], "Greet someone");
    assert_eq!(mixed[0]["instructions"], serde_json::json!([]));

    // 4. tool get -s demo search-docs --json --fields name,inputSchema
    let get = run_cli(
        home.path(),
        None,
        &[
            "tool",
            "get",
            "-s",
            "demo",
            "search-docs",
            "--json",
            "--fields",
            "name,inputSchema",
        ],
        &[],
        None,
    )
    .await;
    assert_eq!(get.status.code(), Some(0));
    let get_json: Value = serde_json::from_slice(&get.stdout).unwrap();
    assert_eq!(get_json["name"], "search-docs");
    assert!(get_json["inputSchema"].is_object());
    assert!(get_json.get("description").is_none());

    // 5. tool call -s demo search-docs query:=rust --json
    let call = run_cli(
        home.path(),
        None,
        &[
            "tool",
            "call",
            "-s",
            "demo",
            "search-docs",
            "query:=rust",
            "--json",
        ],
        &[],
        None,
    )
    .await;
    assert_eq!(call.status.code(), Some(0));
    let call_json: Value = serde_json::from_slice(&call.stdout).unwrap();
    assert!(
        serde_json::to_string(&call_json)
            .unwrap()
            .contains("docs-hit:rust")
    );

    cleanup_sessions(home.path(), &[]).await;
}

#[tokio::test]
async fn s2_multi_session_disambiguation_and_single_auto_select() {
    let srv = spawn_mcp_server(true, None, None).await;
    let home = TempDir::new().unwrap();

    for name in ["alpha", "beta"] {
        let out = run_cli(
            home.path(),
            None,
            &["session", "connect", &srv.url, "--name", name],
            &[],
            None,
        )
        .await;
        assert_eq!(out.status.code(), Some(0));
    }

    let ambig = run_cli(home.path(), None, &["tool", "list"], &[], None).await;
    assert_eq!(ambig.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&ambig.stderr);
    assert!(stderr.contains("alpha") && stderr.contains("beta"));
    assert!(stderr.contains("-s"));

    let close = run_cli(home.path(), None, &["session", "close", "beta"], &[], None).await;
    assert_eq!(close.status.code(), Some(0));

    let auto = run_cli(home.path(), None, &["tool", "list", "--json"], &[], None).await;
    assert_eq!(auto.status.code(), Some(0));
    let tools: Value = serde_json::from_slice(&auto.stdout).unwrap();
    assert!(tools.as_array().unwrap().len() >= 2);

    cleanup_sessions(home.path(), &[]).await;
}

#[tokio::test]
async fn s3_crashed_bridge_auto_respawns_with_session_secrets_and_recovers() {
    let secret = "s3-super-secret-header-42";
    let srv = spawn_mcp_server(true, Some(secret.into()), None).await;
    let home = TempDir::new().unwrap();
    let enc_envs = [
        ("TEA_MCP_CREDENTIAL_STORE", "encrypted-file"),
        ("TEA_MCP_STORE_PASSPHRASE", "s3-passphrase"),
    ];

    let conn = run_cli(
        home.path(),
        None,
        &[
            "session",
            "connect",
            &srv.url,
            "--name",
            "demo",
            "-H",
            &format!("X-Api-Key: {secret}"),
        ],
        &enc_envs,
        None,
    )
    .await;
    assert_eq!(
        conn.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&conn.stderr)
    );

    let paths = AppPaths::resolve(Some(home.path().to_path_buf()));
    let store = SessionStore::new(paths.clone());
    let rec = store
        .load_sessions()
        .unwrap()
        .sessions
        .get("demo")
        .unwrap()
        .clone();
    let pid = rec.bridge_pid.expect("bridge pid recorded");
    force_kill_bridge_and_wait(pid, std::path::Path::new(&rec.bridge_lock_path)).await;

    let recovered = run_cli(
        home.path(),
        None,
        &["tool", "list", "-s", "demo", "--json"],
        &enc_envs,
        None,
    )
    .await;
    assert_eq!(
        recovered.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&recovered.stderr)
    );
    let tools: Value = serde_json::from_slice(&recovered.stdout).unwrap();
    assert!(tools.as_array().unwrap().len() >= 2);
    let stderr = String::from_utf8_lossy(&recovered.stderr);
    assert!(
        stderr.contains("Recovered"),
        "expected recovery notice on stderr, got: {stderr}"
    );
    let sessions_disk = std::fs::read_to_string(paths.sessions_file()).unwrap();
    assert!(!sessions_disk.contains(secret));

    cleanup_sessions(home.path(), &enc_envs).await;
}

#[tokio::test]
async fn s4_non_idempotent_tool_call_disconnect_never_replays() {
    // Real rmcp backend fronted by a TCP proxy that drops the connection mid-flight on `tools/call`
    let backend = spawn_mcp_server(true, None, None).await;
    let backend_addr = backend
        .url
        .strip_prefix("http://")
        .unwrap()
        .strip_suffix("/mcp")
        .unwrap()
        .to_string();

    let calls = Arc::new(AtomicUsize::new(0));
    let calls_c = Arc::clone(&calls);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((client_sock, _)) = listener.accept().await else {
                break;
            };
            let counter = Arc::clone(&calls_c);
            let upstream_addr = backend_addr.clone();
            tokio::spawn(async move {
                if let Ok(up_sock) = tokio::net::TcpStream::connect(&upstream_addr).await {
                    let (mut cr, mut cw) = client_sock.into_split();
                    let (mut ur, mut uw) = up_sock.into_split();
                    let mut c2u = tokio::spawn(async move {
                        let mut b = vec![0u8; 16384];
                        loop {
                            let n = cr.read(&mut b).await.unwrap_or(0);
                            if n == 0 {
                                break;
                            }
                            if String::from_utf8_lossy(&b[..n]).contains("\"tools/call\"") {
                                counter.fetch_add(1, Ordering::SeqCst);
                                break;
                            }
                            if uw.write_all(&b[..n]).await.is_err() {
                                break;
                            }
                        }
                    });
                    let mut u2c = tokio::spawn(async move {
                        let _ = tokio::io::copy(&mut ur, &mut cw).await;
                    });
                    tokio::select! {
                        _ = &mut c2u => { u2c.abort(); }
                        _ = &mut u2c => { c2u.abort(); }
                    }
                }
            });
        }
    });

    let home = TempDir::new().unwrap();
    let url = format!("http://127.0.0.1:{}/mcp", addr.port());
    let conn = run_cli(
        home.path(),
        None,
        &["session", "connect", &url, "--name", "demo"],
        &[],
        None,
    )
    .await;
    assert_eq!(
        conn.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&conn.stderr)
    );

    let call = run_cli(
        home.path(),
        None,
        &[
            "tool",
            "call",
            "-s",
            "demo",
            "create-item",
            "name:=foo",
            "--json",
        ],
        &[],
        None,
    )
    .await;
    assert_eq!(call.status.code(), Some(3));
    assert!(call.stdout.is_empty(), "stdout must be empty on error");
    let err_json: Value = serde_json::from_slice(&call.stderr).unwrap();
    assert_eq!(err_json["error"]["code"], 3);
    assert_eq!(err_json["error"]["retryable"], false);
    assert!(
        err_json["error"]["hint"]
            .as_str()
            .unwrap_or("")
            .contains("session logs")
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "server must receive exactly 1 call"
    );

    cleanup_sessions(home.path(), &[]).await;
}

#[tokio::test]
async fn s5_headless_missing_keychain_refuses_silent_plaintext_fallback() {
    let home = TempDir::new().unwrap();
    let out = run_cli(
        home.path(),
        None,
        &[
            "auth",
            "login",
            "http://127.0.0.1:9/mcp",
            "--grant",
            "client-credentials",
            "--client-id",
            "bot",
            "--client-secret-stdin",
        ],
        &[("TEA_MCP_FORCE_KEYCHAIN_UNAVAILABLE", "1")],
        Some("bot-secret-value\n"),
    )
    .await;
    assert_eq!(out.status.code(), Some(4));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("TEA_MCP_CREDENTIAL_STORE=encrypted-file"));
    assert_eq!(
        std::fs::read_dir(home.path()).unwrap().count(),
        0,
        "no files may be created in TEA_MCP_HOME on keychain refusal"
    );
}

#[tokio::test]
async fn s6_encrypted_file_oauth_login_and_concurrent_refresh() {
    let oauth = spawn_oauth_mcp_server().await;
    let home = TempDir::new().unwrap();
    let enc_envs = [
        ("TEA_MCP_CREDENTIAL_STORE", "encrypted-file"),
        ("TEA_MCP_STORE_PASSPHRASE", "s6-vault-passphrase"),
    ];

    let login = run_cli(
        home.path(),
        None,
        &[
            "auth",
            "login",
            &oauth.mcp_url,
            "--grant",
            "client-credentials",
            "--client-id",
            "bot",
            "--client-secret-stdin",
            "--token-endpoint",
            &oauth.token_endpoint,
            "--json",
        ],
        &enc_envs,
        Some("bot-secret-123\n"),
    )
    .await;
    assert_eq!(
        login.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&login.stderr)
    );

    let enc_bytes = std::fs::read(home.path().join("credentials.enc")).unwrap();
    let enc_lossy = String::from_utf8_lossy(&enc_bytes);
    assert!(!enc_lossy.contains("tok-initial-short"));
    assert!(!enc_lossy.contains("refresh-tok-0"));

    let conn = run_cli(
        home.path(),
        None,
        &["session", "connect", &oauth.mcp_url, "--name", "oauth-demo"],
        &enc_envs,
        None,
    )
    .await;
    assert_eq!(
        conn.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&conn.stderr)
    );

    tokio::time::sleep(Duration::from_millis(1200)).await;

    let (o1, o2) = tokio::join!(
        run_cli(
            home.path(),
            None,
            &["tool", "list", "-s", "oauth-demo", "--json"],
            &enc_envs,
            None
        ),
        run_cli(
            home.path(),
            None,
            &["tool", "list", "-s", "oauth-demo", "--json"],
            &enc_envs,
            None
        ),
    );
    assert_eq!(
        o1.status.code(),
        Some(0),
        "o1 stderr: {}",
        String::from_utf8_lossy(&o1.stderr)
    );
    assert_eq!(
        o2.status.code(),
        Some(0),
        "o2 stderr: {}",
        String::from_utf8_lossy(&o2.stderr)
    );
    assert!(oauth.refresh_count.load(Ordering::SeqCst) >= 1);

    cleanup_sessions(home.path(), &enc_envs).await;
}

#[tokio::test]
async fn s7_proxy_non_loopback_reject_loopback_auth_isolation_and_close_cleanup() {
    let upstream_secret = "s7-upstream-secret-token-999";
    let srv = spawn_mcp_server(
        true,
        Some(upstream_secret.into()),
        Some(upstream_secret.into()),
    )
    .await;
    let home = TempDir::new().unwrap();
    let enc_envs = [
        ("TEA_MCP_CREDENTIAL_STORE", "encrypted-file"),
        ("TEA_MCP_STORE_PASSPHRASE", "s7-pass"),
    ];
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();

    let rej = run_cli(
        home.path(),
        None,
        &[
            "session",
            "connect",
            &srv.url,
            "--name",
            "bad-proxy",
            "--proxy",
            &format!("0.0.0.0:{port}"),
        ],
        &enc_envs,
        None,
    )
    .await;
    assert_eq!(rej.status.code(), Some(4));

    let local_tok = "s7-local-sandbox-token";
    let conn = run_cli(
        home.path(),
        None,
        &[
            "session",
            "connect",
            &srv.url,
            "--name",
            "proxied",
            "-H",
            &format!("X-Api-Key: {upstream_secret}"),
            "--proxy",
            &port.to_string(),
            "--proxy-bearer-token-stdin",
            "--json",
        ],
        &enc_envs,
        Some(&format!("{local_tok}\n")),
    )
    .await;
    assert_eq!(
        conn.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&conn.stderr)
    );
    let conn_json: Value = serde_json::from_slice(&conn.stdout).unwrap();
    let proxy_url = conn_json["proxyUrl"].as_str().unwrap().to_string();
    assert!(proxy_url.starts_with("http://127.0.0.1:"));

    let http = reqwest::Client::new();
    let r401 = http
        .post(&proxy_url)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream")
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{}}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r401.status().as_u16(), 401);

    let mut hdrs = std::collections::HashMap::new();
    hdrs.insert(
        "Authorization".into(),
        tea_mcp::error::RedactedSecret::new(format!("Bearer {local_tok}")),
    );
    let (ntx, _) = tokio::sync::mpsc::channel(4);
    let client = tea_mcp::mcp::connect_rmcp(
        tea_mcp::mcp::McpConnectOptions {
            target: tea_mcp::mcp::McpTransportTarget::Http {
                url: proxy_url.clone(),
                headers: hdrs,
            },
            timeout: Duration::from_secs(5),
            insecure: false,
            auth_manager: None,
            exec_auth: None,
            profile_hint: None,
            shared_secrets: None,
        },
        ntx,
    )
    .await
    .unwrap()
    .client;

    let boom_err = client.call_tool("boom", None).await.unwrap_err();
    assert!(!boom_err.message.contains(upstream_secret));
    client.close().await.unwrap();

    let paths = AppPaths::resolve(Some(home.path().to_path_buf()));
    let logs = std::fs::read_to_string(paths.session_log_file("proxied")).unwrap_or_default();
    assert!(!logs.contains(upstream_secret));

    let close = run_cli(
        home.path(),
        None,
        &["session", "close", "proxied"],
        &enc_envs,
        None,
    )
    .await;
    assert_eq!(close.status.code(), Some(0));
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(http.get(&proxy_url).send().await.is_err());

    let store_choice = tea_mcp::cli::args::CredentialStoreChoice::EncryptedFile(
        tea_mcp::cli::args::EncryptedKeySource::Passphrase(tea_mcp::error::RedactedSecret::new(
            "s7-pass",
        )),
    );
    let backend = tea_mcp::storage::credentials::build_credential_backend(paths, &store_choice);
    assert!(
        backend
            .get_secret(&tea_mcp::storage::credentials::session_slot("proxied"))
            .unwrap()
            .is_none(),
        "session:proxied secret must be deleted on close"
    );
}

#[tokio::test]
async fn s8_untrusted_cwd_config_blocks_env_expansion_and_bulk_skips_stdio() {
    let srv = spawn_mcp_server(true, None, None).await;
    let home = TempDir::new().unwrap();
    let cwd = TempDir::new().unwrap();

    let mcp_json = serde_json::json!({
        "mcpServers": {
            "local-stdio": {
                "command": "echo",
                "args": ["hi"]
            },
            "remote-env": {
                "url": srv.url,
                "headers": {
                    "Authorization": "Bearer ${SECRET_TOKEN}"
                }
            }
        }
    });
    std::fs::write(
        cwd.path().join(".mcp.json"),
        serde_json::to_string_pretty(&mcp_json).unwrap(),
    )
    .unwrap();

    let out = run_cli(
        home.path(),
        Some(cwd.path()),
        &["session", "connect"],
        &[("SECRET_TOKEN", "do-not-expand-me")],
        None,
    )
    .await;
    assert_eq!(out.status.code(), Some(4));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("do-not-expand-me"));
    assert!(stderr.contains("--stdio"));

    let explicit_path = cwd.path().join("explicit.json");
    let explicit_json = serde_json::json!({
        "mcpServers": {
            "remote-ok": {
                "url": srv.url
            },
            "bulk-stdio": {
                "command": "echo",
                "args": ["nope"]
            }
        }
    });
    std::fs::write(
        &explicit_path,
        serde_json::to_string_pretty(&explicit_json).unwrap(),
    )
    .unwrap();

    let bulk = run_cli(
        home.path(),
        Some(cwd.path()),
        &["session", "connect", explicit_path.to_str().unwrap()],
        &[],
        None,
    )
    .await;
    assert_eq!(bulk.status.code(), Some(0));
    let bulk_err = String::from_utf8_lossy(&bulk.stderr);
    assert!(
        bulk_err.contains("--stdio"),
        "expected stdio skip hint on stderr: {bulk_err}"
    );

    cleanup_sessions(home.path(), &[]).await;
}

#[tokio::test]
async fn s9_clean_safe_default_dry_run_prompt_gate_and_yes() {
    let oauth = spawn_oauth_mcp_server().await;
    let srv = spawn_mcp_server(true, None, None).await;
    let home = TempDir::new().unwrap();
    let enc_envs = [
        ("TEA_MCP_CREDENTIAL_STORE", "encrypted-file"),
        ("TEA_MCP_STORE_PASSPHRASE", "s9-pass"),
    ];

    let c = run_cli(
        home.path(),
        None,
        &["session", "connect", &srv.url, "--name", "live-one"],
        &enc_envs,
        None,
    )
    .await;
    assert_eq!(c.status.code(), Some(0));
    let l = run_cli(
        home.path(),
        None,
        &[
            "auth",
            "login",
            &oauth.mcp_url,
            "--grant",
            "client-credentials",
            "--client-id",
            "bot",
            "--client-secret-stdin",
            "--token-endpoint",
            &oauth.token_endpoint,
        ],
        &enc_envs,
        Some("secret\n"),
    )
    .await;
    assert_eq!(l.status.code(), Some(0));
    let orphan_log = home.path().join("logs").join("orphan-dead.log");
    std::fs::write(&orphan_log, "stale\n").unwrap();

    let safe = run_cli(home.path(), None, &["clean", "--json"], &enc_envs, None).await;
    assert_eq!(safe.status.code(), Some(0));
    assert!(!orphan_log.exists());
    let list_s = run_cli(
        home.path(),
        None,
        &["session", "list", "--json"],
        &enc_envs,
        None,
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<Value>(&list_s.stdout)
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let dry = run_cli(
        home.path(),
        None,
        &["clean", "--all", "--dry-run", "--json"],
        &enc_envs,
        None,
    )
    .await;
    assert_eq!(dry.status.code(), Some(0));
    let dry_json: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_json["dryRun"], true);
    let list_s2 = run_cli(
        home.path(),
        None,
        &["session", "list", "--json"],
        &enc_envs,
        None,
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<Value>(&list_s2.stdout)
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let refused = run_cli(home.path(), None, &["clean", "--all"], &enc_envs, None).await;
    assert_eq!(refused.status.code(), Some(1));

    let yes = run_cli(
        home.path(),
        None,
        &["clean", "--all", "--yes", "--json"],
        &enc_envs,
        None,
    )
    .await;
    assert_eq!(yes.status.code(), Some(0));
    let list_s3 = run_cli(
        home.path(),
        None,
        &["session", "list", "--json"],
        &enc_envs,
        None,
    )
    .await;
    assert!(
        serde_json::from_slice::<Value>(&list_s3.stdout)
            .unwrap()
            .as_array()
            .unwrap()
            .is_empty()
    );
    let list_a = run_cli(
        home.path(),
        None,
        &["auth", "list", "--json"],
        &enc_envs,
        None,
    )
    .await;
    assert!(
        serde_json::from_slice::<Value>(&list_a.stdout)
            .unwrap()
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn s10_non_tty_no_color_iso8601_and_grep_exit_5() {
    let srv = spawn_mcp_server(true, None, None).await;
    let home = TempDir::new().unwrap();

    let c = run_cli(
        home.path(),
        None,
        &["session", "connect", &srv.url, "--name", "demo"],
        &[],
        None,
    )
    .await;
    assert_eq!(c.status.code(), Some(0));

    let list = run_cli(
        home.path(),
        None,
        &["session", "list"],
        &[("NO_COLOR", "1")],
        None,
    )
    .await;
    assert_eq!(list.status.code(), Some(0));
    let out = String::from_utf8_lossy(&list.stdout);
    assert!(!out.contains("\x1b["), "must not contain ANSI codes: {out}");
    assert!(
        out.contains("[live]"),
        "must include text status tag: {out}"
    );
    assert!(
        out.contains('Z'),
        "must include ISO-8601 UTC timestamp: {out}"
    );

    let nomatch = run_cli(home.path(), None, &["grep", "nomatch-xyz-999"], &[], None).await;
    assert_eq!(nomatch.status.code(), Some(5));

    let nomatch_json = run_cli(
        home.path(),
        None,
        &["grep", "nomatch-xyz-999", "--json"],
        &[],
        None,
    )
    .await;
    assert_eq!(nomatch_json.status.code(), Some(5));
    assert!(
        nomatch_json.stderr.is_empty(),
        "zero-match grep --json must leave stderr empty: {}",
        String::from_utf8_lossy(&nomatch_json.stderr)
    );
    let parsed_nomatch: Value = serde_json::from_slice(&nomatch_json.stdout).unwrap();
    assert_eq!(parsed_nomatch, serde_json::json!([]));

    cleanup_sessions(home.path(), &[]).await;
}

#[tokio::test]
async fn s11_dual_protocol_resources_subscriptions_prompts_ping_and_log_level() {
    let modern_srv = spawn_mcp_server(true, None, None).await;
    let legacy_srv = spawn_mcp_server(false, None, None).await;
    let home = TempDir::new().unwrap();
    let work = TempDir::new().unwrap();

    for (name, srv, is_modern) in [
        ("demo-modern", &modern_srv, true),
        ("demo-legacy", &legacy_srv, false),
    ] {
        let c = run_cli(
            home.path(),
            Some(work.path()),
            &["session", "connect", &srv.url, "--name", name],
            &[],
            None,
        )
        .await;
        assert_eq!(
            c.status.code(),
            Some(0),
            "{name} connect stderr: {}",
            String::from_utf8_lossy(&c.stderr)
        );

        let rlist = run_cli(
            home.path(),
            Some(work.path()),
            &["resource", "list", "-s", name, "--json"],
            &[],
            None,
        )
        .await;
        assert_eq!(rlist.status.code(), Some(0));
        let rjson: Value = serde_json::from_slice(&rlist.stdout).unwrap();
        assert_eq!(rjson[0]["uri"], "file:///readme.txt");

        let rraw = run_cli(
            home.path(),
            Some(work.path()),
            &[
                "resource",
                "read",
                "-s",
                name,
                "file:///readme.txt",
                "--raw",
            ],
            &[],
            None,
        )
        .await;
        assert_eq!(rraw.status.code(), Some(0));
        assert_eq!(rraw.stdout, b"initial-readme-bytes");

        let sync_name = format!("synced-{name}.txt");
        let sub = run_cli(
            home.path(),
            Some(work.path()),
            &[
                "resource",
                "subscribe",
                "-s",
                name,
                "file:///readme.txt",
                &format!("./{sync_name}"),
            ],
            &[],
            None,
        )
        .await;
        assert_eq!(
            sub.status.code(),
            Some(0),
            "{name} subscribe stderr: {}",
            String::from_utf8_lossy(&sub.stderr)
        );
        let synced_path = work.path().join(&sync_name);
        assert_eq!(
            std::fs::read_to_string(&synced_path).unwrap(),
            "initial-readme-bytes"
        );

        let updated = format!("updated-{name}");
        *srv.resource_body.write().await = updated.clone();
        let _ = srv.updates.send("file:///readme.txt".into());
        for _ in 0..40 {
            if std::fs::read_to_string(&synced_path).unwrap_or_default() == updated {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(std::fs::read_to_string(&synced_path).unwrap(), updated);

        let prompt = run_cli(
            home.path(),
            Some(work.path()),
            &[
                "prompt",
                "get",
                "-s",
                name,
                "greet",
                "name:=alice",
                "--json",
            ],
            &[],
            None,
        )
        .await;
        assert_eq!(prompt.status.code(), Some(0));
        assert!(
            String::from_utf8_lossy(&prompt.stdout).contains("Hello, alice!"),
            "prompt stdout: {}",
            String::from_utf8_lossy(&prompt.stdout)
        );

        let ping = run_cli(
            home.path(),
            Some(work.path()),
            &["session", "ping", name, "--json"],
            &[],
            None,
        )
        .await;
        assert_eq!(ping.status.code(), Some(0));
        let ping_json: Value = serde_json::from_slice(&ping.stdout).unwrap();
        assert!(ping_json["rttMs"].is_u64());

        let ll = run_cli(
            home.path(),
            Some(work.path()),
            &["session", "log-level", "info", name],
            &[],
            None,
        )
        .await;
        if is_modern {
            assert_eq!(ll.status.code(), Some(2));
            assert!(String::from_utf8_lossy(&ll.stderr).contains("SEP-2577"));
        } else {
            assert_eq!(ll.status.code(), Some(0));
        }
    }

    cleanup_sessions(home.path(), &[]).await;
}

#[tokio::test]
async fn f1_short_home_clean_preserves_live_socket_and_all_clean_stops_bridge() {
    let srv = spawn_mcp_server(true, None, None).await;
    let short_dir =
        std::env::temp_dir().join(format!("tmf1-{}", &uuid::Uuid::new_v4().to_string()[..8]));
    std::fs::create_dir_all(&short_dir).unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();

    let conn = run_cli(
        &short_dir,
        None,
        &[
            "session",
            "connect",
            &srv.url,
            "--name",
            "demo",
            "--proxy",
            &port.to_string(),
        ],
        &[],
        None,
    )
    .await;
    assert_eq!(
        conn.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&conn.stderr)
    );

    // Safe bare `clean` MUST NOT delete live `.sock` inside `bridges_dir()`
    let safe_clean = run_cli(&short_dir, None, &["clean", "--json"], &[], None).await;
    assert_eq!(safe_clean.status.code(), Some(0));

    let ping = run_cli(
        &short_dir,
        None,
        &["session", "ping", "demo", "--json"],
        &[],
        None,
    )
    .await;
    assert_eq!(
        ping.status.code(),
        Some(0),
        "live session broke after bare clean: {}",
        String::from_utf8_lossy(&ping.stderr)
    );

    // `clean --all --yes` MUST shut down bridge & proxy BEFORE deleting socket files
    let all_clean = run_cli(
        &short_dir,
        None,
        &["clean", "--all", "--yes", "--json"],
        &[],
        None,
    )
    .await;
    assert_eq!(all_clean.status.code(), Some(0));
    tokio::time::sleep(Duration::from_millis(150)).await;
    let probe = reqwest::Client::new()
        .get(format!("http://127.0.0.1:{port}/mcp"))
        .send()
        .await;
    assert!(
        probe.is_err(),
        "proxy port must be closed after `clean --all --yes`"
    );

    let _ = std::fs::remove_dir_all(&short_dir);
}

#[tokio::test]
async fn f3_f4_f6_stdin_key_dash_insecure_stderr_warning_and_logs_since() {
    let srv = spawn_mcp_server(true, None, None).await;
    let home = TempDir::new().unwrap();

    // F4: --insecure emits warning on stderr while keeping --json stdout pure
    let conn = run_cli(
        home.path(),
        None,
        &[
            "session",
            "connect",
            &srv.url,
            "--name",
            "demo",
            "--insecure",
            "--json",
        ],
        &[],
        None,
    )
    .await;
    assert_eq!(conn.status.code(), Some(0));
    let _: Value = serde_json::from_slice(&conn.stdout).expect("stdout must be pure JSON");
    assert!(
        String::from_utf8_lossy(&conn.stderr).contains("--insecure"),
        "expected --insecure warning on stderr: {}",
        String::from_utf8_lossy(&conn.stderr)
    );

    // F3: key:=- reads argument value from stdin
    let call = run_cli(
        home.path(),
        None,
        &[
            "tool",
            "call",
            "-s",
            "demo",
            "search-docs",
            "query:=-",
            "--json",
        ],
        &[],
        Some("stdin-query-val"),
    )
    .await;
    assert_eq!(
        call.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&call.stderr)
    );
    assert!(
        String::from_utf8_lossy(&call.stdout).contains("docs-hit:stdin-query-val"),
        "stdout: {}",
        String::from_utf8_lossy(&call.stdout)
    );

    // F6: session logs --since filters & rejects invalid syntax
    let bad_since = run_cli(
        home.path(),
        None,
        &["session", "logs", "demo", "--since", "not-a-timestamp"],
        &[],
        None,
    )
    .await;
    assert_eq!(bad_since.status.code(), Some(1));

    let future_since = run_cli(
        home.path(),
        None,
        &[
            "session",
            "logs",
            "demo",
            "--since",
            "2099-01-01T00:00:00Z",
            "--json",
        ],
        &[],
        None,
    )
    .await;
    assert_eq!(future_since.status.code(), Some(0));
    let future_arr: Value = serde_json::from_slice(&future_since.stdout).unwrap();
    assert!(future_arr.as_array().unwrap().is_empty());

    let recent_since = run_cli(
        home.path(),
        None,
        &["session", "logs", "demo", "--since", "5m", "--json"],
        &[],
        None,
    )
    .await;
    assert_eq!(recent_since.status.code(), Some(0));
    let recent_arr: Value = serde_json::from_slice(&recent_since.stdout).unwrap();
    assert!(!recent_arr.as_array().unwrap().is_empty());

    cleanup_sessions(home.path(), &[]).await;
}

#[tokio::test]
async fn dead_bridge_refuses_non_idempotent_tool_call_without_respawn() {
    let srv = spawn_mcp_server(true, None, None).await;
    let home = TempDir::new().unwrap();

    let conn = run_cli(
        home.path(),
        None,
        &["session", "connect", &srv.url, "--name", "demo"],
        &[],
        None,
    )
    .await;
    assert_eq!(conn.status.code(), Some(0));

    let paths = AppPaths::resolve(Some(home.path().to_path_buf()));
    let store = SessionStore::new(paths);
    let rec = store
        .load_sessions()
        .unwrap()
        .sessions
        .get("demo")
        .unwrap()
        .clone();
    let pid = rec.bridge_pid.expect("bridge pid recorded");
    force_kill_bridge_and_wait(pid, std::path::Path::new(&rec.bridge_lock_path)).await;

    let call = run_cli(
        home.path(),
        None,
        &[
            "tool",
            "call",
            "-s",
            "demo",
            "create-item",
            "name:=foo",
            "--json",
        ],
        &[],
        None,
    )
    .await;
    assert_eq!(call.status.code(), Some(3));
    assert!(
        call.stdout.is_empty(),
        "stdout must be empty on bridge_down"
    );
    let err_json: Value = serde_json::from_slice(&call.stderr).unwrap();
    assert_eq!(err_json["error"]["code"], 3);
    assert_eq!(err_json["error"]["category"], "bridge_down");
    assert_eq!(err_json["error"]["retryable"], false);
    assert_eq!(
        srv.create_item_calls.load(Ordering::SeqCst),
        0,
        "non-idempotent call against dead bridge must never respawn or call upstream"
    );
    let after = store
        .load_sessions()
        .unwrap()
        .sessions
        .get("demo")
        .unwrap()
        .clone();
    assert_eq!(after.instance_id, rec.instance_id);
    assert!(!is_bridge_alive(std::path::Path::new(
        &after.bridge_lock_path
    )));

    cleanup_sessions(home.path(), &[]).await;
}

#[tokio::test]
async fn json_stdout_remote_tool_is_error_exits_2_and_close_all_requires_yes() {
    let srv = spawn_mcp_server(true, None, None).await;
    let home = TempDir::new().unwrap();

    let conn = run_cli(
        home.path(),
        None,
        &["session", "connect", &srv.url, "--name", "demo"],
        &[],
        None,
    )
    .await;
    assert_eq!(conn.status.code(), Some(0));

    // Remote isError=true returns exit 2 with projected JSON on stdout and empty stderr.
    let soft = run_cli(
        home.path(),
        None,
        &["tool", "call", "-s", "demo", "soft-error", "--json"],
        &[],
        None,
    )
    .await;
    assert_eq!(soft.status.code(), Some(2));
    assert!(
        soft.stderr.is_empty(),
        "remote isError=true --json must leave stderr empty: {}",
        String::from_utf8_lossy(&soft.stderr)
    );
    let soft_json: Value = serde_json::from_slice(&soft.stdout).unwrap();
    assert_eq!(soft_json["isError"], true);
    assert!(
        serde_json::to_string(&soft_json)
            .unwrap()
            .contains("domain tool failure")
    );

    // Non-interactive `session close --all` without `--yes` must fail with exit 1 and preserve live session.
    let refused = run_cli(home.path(), None, &["session", "close", "--all"], &[], None).await;
    assert_eq!(refused.status.code(), Some(1));
    let listed = run_cli(home.path(), None, &["session", "list", "--json"], &[], None).await;
    assert_eq!(listed.status.code(), Some(0));
    let rows: Value = serde_json::from_slice(&listed.stdout).unwrap();
    assert_eq!(rows.as_array().unwrap().len(), 1);
    assert_eq!(rows[0]["name"], "demo");
    assert_eq!(rows[0]["status"], "live");

    cleanup_sessions(home.path(), &[]).await;
}

#[tokio::test]
async fn proxy_token_validation_and_session_restart_lifecycle() {
    let srv = spawn_mcp_server(true, None, None).await;
    let home = TempDir::new().unwrap();

    // 1. Without --proxy, TEA_MCP_PROXY_BEARER_TOKEN must be ignored (no keychain touch on headless).
    let no_proxy = run_cli(
        home.path(),
        None,
        &["session", "connect", &srv.url, "--name", "plain", "--json"],
        &[
            ("TEA_MCP_PROXY_BEARER_TOKEN", "unrelated-shell-token"),
            ("TEA_MCP_FORCE_KEYCHAIN_UNAVAILABLE", "1"),
        ],
        None,
    )
    .await;
    assert_eq!(
        no_proxy.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&no_proxy.stderr)
    );
    let paths = AppPaths::resolve(Some(home.path().to_path_buf()));
    let store = SessionStore::new(paths);
    let plain_rec = store
        .load_sessions()
        .unwrap()
        .sessions
        .get("plain")
        .unwrap()
        .clone();
    assert!(!plain_rec.proxy_auth_required);
    assert!(!plain_rec.has_session_secrets);

    // 2. --proxy-bearer-token-stdin without --proxy must return exit 1 (usage).
    let bad_flag = run_cli(
        home.path(),
        None,
        &[
            "session",
            "connect",
            &srv.url,
            "--name",
            "bad-flag",
            "--proxy-bearer-token-stdin",
        ],
        &[],
        Some("tok\n"),
    )
    .await;
    assert_eq!(bad_flag.status.code(), Some(1));

    // 3. Whitespace-only proxy token via env OR stdin must fail closed with exit 4 even on 127.0.0.1.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let blank_env = run_cli(
        home.path(),
        None,
        &[
            "session",
            "connect",
            &srv.url,
            "--name",
            "blank-env",
            "--proxy",
            &format!("127.0.0.1:{port}"),
        ],
        &[("TEA_MCP_PROXY_BEARER_TOKEN", "   ")],
        None,
    )
    .await;
    assert_eq!(blank_env.status.code(), Some(4));

    let blank_stdin = run_cli(
        home.path(),
        None,
        &[
            "session",
            "connect",
            &srv.url,
            "--name",
            "blank-stdin",
            "--proxy",
            &format!("127.0.0.1:{port}"),
            "--proxy-bearer-token-stdin",
        ],
        &[],
        Some("   \n"),
    )
    .await;
    assert_eq!(blank_stdin.status.code(), Some(4));

    // 4. session restart waits for old bridge exit and rotates instance_id cleanly.
    let old_instance = plain_rec.instance_id.clone();
    let restarted = run_cli(
        home.path(),
        None,
        &["session", "restart", "plain", "--json"],
        &[],
        None,
    )
    .await;
    assert_eq!(
        restarted.status.code(),
        Some(0),
        "restart stderr: {}",
        String::from_utf8_lossy(&restarted.stderr)
    );
    let restart_json: Value = serde_json::from_slice(&restarted.stdout).unwrap();
    assert_ne!(
        restart_json["instanceId"].as_str(),
        Some(old_instance.as_str()),
        "session restart must spawn a fresh bridge instance"
    );

    cleanup_sessions(home.path(), &[]).await;
}

#[tokio::test]
async fn session_show_reports_live_after_crashed_bridge_auto_recovery() {
    let srv = spawn_mcp_server(true, None, None).await;
    let home = TempDir::new().unwrap();

    let conn = run_cli(
        home.path(),
        None,
        &["session", "connect", &srv.url, "--name", "show-recover"],
        &[],
        None,
    )
    .await;
    assert_eq!(
        conn.status.code(),
        Some(0),
        "connect stderr: {}",
        String::from_utf8_lossy(&conn.stderr)
    );

    let paths = AppPaths::resolve(Some(home.path().to_path_buf()));
    let store = SessionStore::new(paths);
    let rec = store
        .load_sessions()
        .unwrap()
        .sessions
        .get("show-recover")
        .unwrap()
        .clone();
    let pid = rec.bridge_pid.expect("bridge pid recorded");
    force_kill_bridge_and_wait(pid, std::path::Path::new(&rec.bridge_lock_path)).await;

    let shown = run_cli(
        home.path(),
        None,
        &["session", "show", "show-recover", "--json"],
        &[],
        None,
    )
    .await;
    assert_eq!(
        shown.status.code(),
        Some(0),
        "show stderr: {}",
        String::from_utf8_lossy(&shown.stderr)
    );
    let stderr = String::from_utf8_lossy(&shown.stderr);
    assert!(
        stderr.contains("Recovered crashed bridge"),
        "expected recovery notice on stderr, got: {stderr}"
    );
    let data: Value = serde_json::from_slice(&shown.stdout).unwrap();
    assert_eq!(
        data["status"].as_str(),
        Some("live"),
        "session show must report status=live after auto-recovering crashed bridge, got: {data}"
    );
    assert!(
        data["serverInfo"].is_object(),
        "session show must include live serverInfo after recovery, got: {data}"
    );

    cleanup_sessions(home.path(), &[]).await;
}

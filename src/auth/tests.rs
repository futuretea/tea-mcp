use super::*;
use crate::cli::args::EncryptedKeySource;
use crate::storage::credentials::EncryptedFileBackend;
use axum::Json;
use axum::routing::post;
use tempfile::TempDir;

#[tokio::test]
async fn auth_login_rejects_authorization_code_when_prompt_gate_disallows_interaction() {
    let dir = TempDir::new().unwrap();
    let paths = AppPaths::resolve(Some(dir.path().to_path_buf()));
    let choice = CredentialStoreChoice::EncryptedFile(EncryptedKeySource::Passphrase(
        RedactedSecret::new("pass"),
    ));
    let backend: Arc<dyn CredentialBackend> = Arc::new(EncryptedFileBackend::new(
        paths.clone(),
        EncryptedKeySource::Passphrase(RedactedSecret::new("pass")),
    ));
    let sessions = SessionStore::new(paths.clone());
    let args = AuthLoginArgs {
        server: "https://mcp.example.com".into(),
        profile: "default".into(),
        grant: AuthGrant::AuthorizationCode,
        scope: None,
        client_id: None,
        client_secret_stdin: false,
        client_key: None,
        client_key_alg: "RS256".into(),
        client_metadata_url: None,
        client_name: "tea-mcp".into(),
        token_endpoint: None,
        callback_host: "127.0.0.1".into(),
        callback_port: None,
    };
    let non_tty = PromptGate {
        stdin_tty: false,
        stdout_tty: false,
        no_prompt: false,
        ci: true,
    };
    let err = run_auth_login(
        &args, &paths, &choice, backend, &sessions, non_tty, None, false,
    )
    .await
    .unwrap_err();
    assert_eq!(err.exit.as_u8(), 1);
    assert!(
        err.hint
            .as_deref()
            .unwrap_or("")
            .contains("client-credentials")
    );
}

#[tokio::test]
async fn client_credentials_login_persists_encrypted_token_and_metadata() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let token_ep = format!("{base_url}/token");

    let app = Router::new().route(
        "/token",
        post(|| async {
            Json(serde_json::json!({
                "access_token": "cc_tok_live_999",
                "token_type": "Bearer",
                "expires_in": 3600
            }))
        }),
    );
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = TempDir::new().unwrap();
    let paths = AppPaths::resolve(Some(dir.path().to_path_buf()));
    let choice = CredentialStoreChoice::EncryptedFile(EncryptedKeySource::Passphrase(
        RedactedSecret::new("pass123"),
    ));
    let backend: Arc<dyn CredentialBackend> = Arc::new(EncryptedFileBackend::new(
        paths.clone(),
        EncryptedKeySource::Passphrase(RedactedSecret::new("pass123")),
    ));
    let sessions = SessionStore::new(paths.clone());
    let args = AuthLoginArgs {
        server: base_url.clone(),
        profile: "ci".into(),
        grant: AuthGrant::ClientCredentials,
        scope: Some("tools:read".into()),
        client_id: Some("ci-bot".into()),
        client_secret_stdin: true,
        client_key: None,
        client_key_alg: "RS256".into(),
        client_metadata_url: None,
        client_name: "tea-mcp".into(),
        token_endpoint: Some(token_ep),
        callback_host: "127.0.0.1".into(),
        callback_port: None,
    };
    let non_tty = PromptGate {
        stdin_tty: false,
        stdout_tty: false,
        no_prompt: true,
        ci: true,
    };

    let meta = run_auth_login(
        &args,
        &paths,
        &choice,
        Arc::clone(&backend),
        &sessions,
        non_tty,
        Some(RedactedSecret::new("secret-xyz")),
        false,
    )
    .await
    .unwrap();
    assert_eq!(meta.profile, "ci");
    assert_eq!(meta.store_backend, "encrypted-file");
    assert_eq!(meta.grant, "client-credentials");

    let raw = std::fs::read_to_string(paths.encrypted_credentials_file()).unwrap();
    assert!(!raw.contains("cc_tok_live_999"));

    let sink = Arc::new(std::sync::RwLock::new(Vec::new()));
    let mgr = build_runtime_auth_manager(
        &base_url,
        "ci",
        &paths,
        backend,
        false,
        Some(Arc::clone(&sink)),
    )
    .await
    .unwrap()
    .expect("manager loaded");
    assert_eq!(mgr.get_access_token().await.unwrap(), "cc_tok_live_999");
    assert!(sink.read().unwrap().iter().any(|s| s == "cc_tok_live_999"));

    srv.abort();
}

#[test]
fn validate_authorization_url_rejects_disallowed_schemes_and_non_loopback_http() {
    assert!(validate_authorization_url("https://auth.example.com/authorize", false).is_ok());
    assert!(validate_authorization_url("http://127.0.0.1:8080/authorize", true).is_ok());
    for bad in [
        "file:///etc/passwd",
        "smb://evil.local/share/run",
        "javascript:alert(1)",
        "ssh://host",
        "http://auth.example.com/authorize",
        "http://127.0.0.1:8080/authorize",
    ] {
        let allow_local = bad == "http://auth.example.com/authorize";
        let err =
            validate_authorization_url(bad, allow_local).expect_err(&format!("must reject {bad}"));
        assert_eq!(err.exit.as_u8(), 4);
    }
}

#[tokio::test]
async fn runtime_auth_manager_blocks_private_rfc1918_metadata_for_public_server() {
    use axum::routing::get;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Bind a real reachable loopback server to prove SSRF guard blocks before any HTTP request is sent.
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().route(
        "/.well-known/oauth-protected-resource",
        get(move || {
            let h = Arc::clone(&hits_srv);
            async move {
                h.fetch_add(1, Ordering::SeqCst);
                Json(serde_json::json!({
                    "resource": "https://mcp.example.com",
                    "authorization_servers": [format!("http://{addr}")]
                }))
            }
        }),
    );
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let mgr = new_auth_manager("https://mcp.example.com", false)
        .await
        .unwrap();
    let challenge =
        format!("Bearer resource_metadata=\"http://{addr}/.well-known/oauth-protected-resource\"");
    let err = mgr
        .resolve_metadata_from_challenge(Some(&challenge))
        .await
        .expect_err("public server must not follow private/loopback metadata URL");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "SSRF guard must block private/loopback metadata URL before sending any request (err: {err})"
    );
    srv.abort();
}

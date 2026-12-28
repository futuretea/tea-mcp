use super::*;
use crate::cli::args::EncryptedKeySource;
use crate::storage::credentials::EncryptedFileBackend;
use axum::routing::{get, post};
use axum::{Json, Router};
use tempfile::TempDir;
use tokio::sync::Mutex;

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
        provider: None,
        token_stdin: false,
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
        progress_jsonl: false,
        redirect_url_stdin: false,
        no_open: false,
    };
    let non_tty = PromptGate {
        stdin_tty: false,
        stdout_tty: false,
        no_prompt: false,
        ci: true,
    };
    let err = run_auth_login(
        &args,
        &paths,
        &choice,
        backend,
        &sessions,
        non_tty,
        AuthLoginSecrets {
            client_secret: None,
            bearer_token: None,
        },
        false,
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
        provider: None,
        token_stdin: false,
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
        progress_jsonl: false,
        redirect_url_stdin: false,
        no_open: false,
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
        AuthLoginSecrets {
            client_secret: Some(RedactedSecret::new("secret-xyz")),
            bearer_token: None,
        },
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
    assert!(validate_authorization_url("https://localhost./authorize", false).is_err());
    assert!(validate_authorization_url("https://app.localhost/authorize", false).is_err());
    assert!(validate_authorization_url("https://[::ffff:127.0.0.1]/authorize", false).is_err());
    assert!(validate_authorization_url("https://[::ffff:127.0.0.1]/authorize", true).is_ok());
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

async fn attempt_dcr_registration(
    server_url: &str,
    registration_endpoint: &str,
    timeout: std::time::Duration,
) -> Result<
    Result<rmcp::transport::auth::OAuthClientConfig, rmcp::transport::auth::AuthError>,
    tokio::time::error::Elapsed,
> {
    let mut mgr = new_auth_manager(server_url, false).await.unwrap();
    let mut meta = AuthorizationMetadata::default();
    meta.authorization_endpoint = "https://auth.corp.invalid/authorize".into();
    meta.token_endpoint = "https://auth.corp.invalid/token".into();
    meta.registration_endpoint = Some(registration_endpoint.to_string());
    meta.response_types_supported = Some(vec!["code".into()]);
    meta.code_challenge_methods_supported = Some(vec!["S256".into()]);
    mgr.set_metadata(meta);
    tokio::time::timeout(
        timeout,
        mgr.register_client("tea-mcp", "http://127.0.0.1:8080/callback", &[]),
    )
    .await
}

#[tokio::test]
async fn runtime_auth_manager_blocks_loopback_and_link_local_for_non_loopback_server() {
    use axum::routing::get;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Bind a real reachable loopback server to prove SSRF guard blocks before any HTTP request is sent.
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get({
                let h = Arc::clone(&hits_srv);
                move || {
                    let h = Arc::clone(&h);
                    async move {
                        h.fetch_add(1, Ordering::SeqCst);
                        Json(serde_json::json!({
                            "resource": "http://mcp.invalid",
                            "authorization_servers": [format!("http://{addr}")]
                        }))
                    }
                }
            }),
        )
        .route(
            "/register",
            post(move || {
                let h = Arc::clone(&hits_srv);
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    Json(serde_json::json!({ "client_id": "should-never-reach" }))
                }
            }),
        );
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Use matching `http://` schemes so discovery exercises the loopback-host SSRF check (not HTTPS downgrade).
    let mgr = new_auth_manager("http://mcp.invalid", false).await.unwrap();
    let challenge =
        format!("Bearer resource_metadata=\"http://{addr}/.well-known/oauth-protected-resource\"");
    let err = mgr
        .resolve_metadata_from_challenge(Some(&challenge))
        .await
        .expect_err("non-loopback server must not follow loopback metadata URL");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "SSRF guard must block loopback metadata URL before sending any request (err: {err})"
    );

    let block_timeout = std::time::Duration::from_secs(2);
    let loopback_err = attempt_dcr_registration(
        "https://mcp.invalid",
        &format!("http://{addr}/register"),
        block_timeout,
    )
    .await
    .expect("loopback SSRF rejection must happen immediately without timing out")
    .expect_err("non-loopback server must reject loopback registration endpoint");
    assert!(
        loopback_err.to_string().contains("address not allowed"),
        "expected address policy rejection for loopback endpoint, got: {loopback_err}"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "SSRF guard must block loopback registration request before sending any HTTP request"
    );

    let imds_err = attempt_dcr_registration(
        "https://mcp.invalid",
        "https://169.254.169.254/register",
        block_timeout,
    )
    .await
    .expect("link-local/IMDS SSRF rejection must happen immediately without timing out")
    .expect_err("link-local/IMDS endpoint must remain blocked");
    assert!(
        imds_err.to_string().contains("address not allowed"),
        "expected address policy rejection for link-local/IMDS endpoint, got: {imds_err}"
    );

    srv.abort();
}

#[tokio::test]
async fn runtime_auth_manager_allows_private_addresses_by_default() {
    let probe_timeout = std::time::Duration::from_millis(200);
    for endpoint in [
        "https://10.0.0.1:0/register",
        "https://100.64.0.1:0/register",
        "https://[fd00::1]:0/register",
    ] {
        match attempt_dcr_registration("https://mcp.corp.invalid", endpoint, probe_timeout).await {
            Ok(Err(err)) => {
                assert!(
                    !err.to_string().contains("address not allowed"),
                    "private address `{endpoint}` must be allowed by OAuth address policy, got: {err}"
                );
            }
            // Pre-connect address policy rejection happens synchronously before any socket I/O;
            // hitting the connect timeout means the address passed the SSRF policy check.
            Err(_elapsed) => {}
            Ok(Ok(_)) => panic!("unexpected successful registration against `{endpoint}`"),
        }
    }
}

#[tokio::test]
async fn authorization_code_pkce_dcr_callback_persists_encrypted_token_and_loads_runtime_manager() {
    use axum::http::StatusCode;
    use base64::Engine;
    use sha2::{Digest, Sha256};

    let expected_challenge: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let expected_challenge_tok = Arc::clone(&expected_challenge);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let issuer = base_url.clone();

    let meta_base = base_url.clone();
    let app = Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get(move || {
                let b = meta_base.clone();
                async move {
                    Json(serde_json::json!({
                        "issuer": b,
                        "authorization_endpoint": format!("{b}/authorize"),
                        "token_endpoint": format!("{b}/token"),
                        "registration_endpoint": format!("{b}/register"),
                        "response_types_supported": ["code"],
                        "grant_types_supported": ["authorization_code", "refresh_token"],
                        "code_challenge_methods_supported": ["S256"],
                        "authorization_response_iss_parameter_supported": true
                    }))
                }
            }),
        )
        .route(
            "/register",
            post(|Json(body): Json<serde_json::Value>| async move {
                (
                    StatusCode::CREATED,
                    Json(serde_json::json!({
                        "client_id": "dcr-client-42",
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
            post(move |body: String| {
                let expected = Arc::clone(&expected_challenge_tok);
                async move {
                    let form: HashMap<String, String> =
                        url::form_urlencoded::parse(body.as_bytes())
                            .into_owned()
                            .collect();
                    assert_eq!(
                        form.get("grant_type").map(String::as_str),
                        Some("authorization_code")
                    );
                    assert_eq!(form.get("code").map(String::as_str), Some("pkce_code_777"));
                    assert_eq!(
                        form.get("client_id").map(String::as_str),
                        Some("dcr-client-42")
                    );
                    let verifier = form
                        .get("code_verifier")
                        .expect("missing PKCE code_verifier");
                    let digest = Sha256::digest(verifier.as_bytes());
                    let computed = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
                    let recorded = expected.lock().await.clone().expect("recorded challenge");
                    assert_eq!(computed, recorded, "PKCE S256 code_verifier mismatch");

                    Json(serde_json::json!({
                        "access_token": "pkce_tok_live_888",
                        "refresh_token": "pkce_ref_888",
                        "token_type": "Bearer",
                        "expires_in": 3600
                    }))
                }
            }),
        );
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = TempDir::new().unwrap();
    let paths = AppPaths::resolve(Some(dir.path().to_path_buf()));
    let backend: Arc<dyn CredentialBackend> = Arc::new(EncryptedFileBackend::new(
        paths.clone(),
        EncryptedKeySource::Passphrase(RedactedSecret::new("pkce-pass")),
    ));
    let profile_key = canonical_profile_key(&base_url, "browser").unwrap();
    let mut manager = new_auth_manager(&base_url, false).await.unwrap();
    manager.set_credential_store(ProfileCredentialStore::new(
        &profile_key,
        paths.clone(),
        Arc::clone(&backend),
    ));

    let args = AuthLoginArgs {
        server: base_url.clone(),
        profile: "browser".into(),
        grant: AuthGrant::AuthorizationCode,
        provider: None,
        token_stdin: false,
        scope: Some("tools:read".into()),
        client_id: None,
        client_secret_stdin: false,
        client_key: None,
        client_key_alg: "RS256".into(),
        client_metadata_url: None,
        client_name: "tea-mcp-test".into(),
        token_endpoint: None,
        callback_host: "127.0.0.1".into(),
        callback_port: None,
        progress_jsonl: false,
        redirect_url_stdin: false,
        no_open: false,
    };

    let expected_challenge_open = Arc::clone(&expected_challenge);
    let iss_cb = issuer.clone();
    let (discovered_issuer, exp, grant_label) = run_authorization_code_grant_with_opener(
        &args,
        &base_url,
        &["tools:read".into()],
        None,
        manager,
        move |auth_url| {
            let parsed = Url::parse(auth_url).expect("valid auth URL");
            let q: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
            assert_eq!(q.get("response_type").map(String::as_str), Some("code"));
            assert_eq!(
                q.get("code_challenge_method").map(String::as_str),
                Some("S256")
            );
            let challenge = q.get("code_challenge").expect("code_challenge").clone();
            let state = q.get("state").expect("state").clone();
            let redirect_uri = q.get("redirect_uri").expect("redirect_uri").clone();

            tokio::spawn(async move {
                *expected_challenge_open.lock().await = Some(challenge);
                let mut cb = Url::parse(&redirect_uri).unwrap();
                cb.query_pairs_mut()
                    .append_pair("code", "pkce_code_777")
                    .append_pair("state", &state)
                    .append_pair("iss", &iss_cb);
                let resp = reqwest::get(cb).await.expect("send loopback callback");
                assert!(resp.status().is_success());
            });
        },
    )
    .await
    .expect("PKCE authorization-code login should succeed");

    assert_eq!(discovered_issuer.as_deref(), Some(issuer.as_str()));
    assert!(exp.is_some());
    assert_eq!(grant_label, "authorization-code");

    // Verify encrypted vault does not expose plaintext token and runtime manager loads it cleanly.
    let raw = std::fs::read_to_string(paths.encrypted_credentials_file()).unwrap();
    assert!(!raw.contains("pkce_tok_live_888"));

    let mgr = build_runtime_auth_manager(&base_url, "browser", &paths, backend, false, None)
        .await
        .unwrap()
        .expect("PKCE manager must load persisted credentials");
    assert_eq!(mgr.get_access_token().await.unwrap(), "pkce_tok_live_888");

    srv.abort();
}

#[tokio::test]
async fn authorization_code_callback_rejects_mismatched_state_and_access_denied() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let token_hits = Arc::new(AtomicUsize::new(0));
    let token_hits_srv = Arc::clone(&token_hits);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let meta_base = base_url.clone();
    let app = Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get(move || {
                let b = meta_base.clone();
                async move {
                    Json(serde_json::json!({
                        "issuer": b,
                        "authorization_endpoint": format!("{b}/authorize"),
                        "token_endpoint": format!("{b}/token"),
                        "response_types_supported": ["code"],
                        "grant_types_supported": ["authorization_code"],
                        "code_challenge_methods_supported": ["S256"]
                    }))
                }
            }),
        )
        .route(
            "/token",
            post(move || {
                let hits = Arc::clone(&token_hits_srv);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    Json(serde_json::json!({
                        "access_token": "should_never_be_issued",
                        "token_type": "Bearer"
                    }))
                }
            }),
        );
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    for (case_name, send_error) in [("csrf_mismatch", false), ("access_denied", true)] {
        token_hits.store(0, Ordering::SeqCst);
        let dir = TempDir::new().unwrap();
        let paths = AppPaths::resolve(Some(dir.path().to_path_buf()));
        let backend: Arc<dyn CredentialBackend> = Arc::new(EncryptedFileBackend::new(
            paths.clone(),
            EncryptedKeySource::Passphrase(RedactedSecret::new("neg-pass")),
        ));
        let profile_key = canonical_profile_key(&base_url, case_name).unwrap();
        let mut manager = new_auth_manager(&base_url, false).await.unwrap();
        manager.set_credential_store(ProfileCredentialStore::new(
            &profile_key,
            paths.clone(),
            Arc::clone(&backend),
        ));

        let args = AuthLoginArgs {
            server: base_url.clone(),
            profile: case_name.into(),
            grant: AuthGrant::AuthorizationCode,
            provider: None,
            token_stdin: false,
            scope: None,
            client_id: Some("pre-reg-client".into()),
            client_secret_stdin: false,
            client_key: None,
            client_key_alg: "RS256".into(),
            client_metadata_url: None,
            client_name: "tea-mcp-test".into(),
            token_endpoint: None,
            callback_host: "127.0.0.1".into(),
            callback_port: None,
            progress_jsonl: false,
            redirect_url_stdin: false,
            no_open: false,
        };

        let err = run_authorization_code_grant_with_opener(
            &args,
            &base_url,
            &[],
            None,
            manager,
            move |auth_url| {
                let parsed = Url::parse(auth_url).unwrap();
                let q: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
                let redirect_uri = q.get("redirect_uri").unwrap().clone();
                tokio::spawn(async move {
                    let mut cb = Url::parse(&redirect_uri).unwrap();
                    if send_error {
                        cb.query_pairs_mut()
                            .append_pair("error", "access_denied")
                            .append_pair("error_description", "user rejected");
                    } else {
                        cb.query_pairs_mut()
                            .append_pair("code", "stolen_code")
                            .append_pair("state", "wrong_csrf_state");
                    }
                    let _ = reqwest::get(cb).await;
                });
            },
        )
        .await
        .expect_err(&format!("{case_name} must fail"));
        assert_eq!(err.exit.as_u8(), 4, "case {case_name}: {err}");
        assert_eq!(
            token_hits.load(Ordering::SeqCst),
            0,
            "case {case_name} must not contact /token"
        );
        if send_error {
            assert!(
                err.message.contains("access_denied") && err.message.contains("user rejected"),
                "unexpected access_denied message: {}",
                err.message
            );
        } else {
            assert!(
                err.message.to_ascii_lowercase().contains("state"),
                "unexpected csrf mismatch message: {}",
                err.message
            );
        }
        assert!(
            !paths.encrypted_credentials_file().exists(),
            "case {case_name} must not persist credentials"
        );
    }

    srv.abort();
}

#[tokio::test]
async fn client_credentials_private_key_jwt_signs_assertion_and_persists_token() {
    use base64::Engine;
    use std::sync::atomic::{AtomicUsize, Ordering};

    for use_discovery in [true, false] {
        let discovery_hits = Arc::new(AtomicUsize::new(0));
        let discovery_hits_srv = Arc::clone(&discovery_hits);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let token_ep = format!("{base_url}/token");
        let expected_aud = if use_discovery {
            base_url.clone()
        } else {
            token_ep.clone()
        };

        let meta_base = base_url.clone();
        let app = Router::new()
            .route(
                "/.well-known/oauth-authorization-server",
                get(move || {
                    let b = meta_base.clone();
                    let hits = Arc::clone(&discovery_hits_srv);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        Json(serde_json::json!({
                            "issuer": b,
                            "authorization_endpoint": format!("{b}/authorize"),
                            "token_endpoint": format!("{b}/token"),
                            "grant_types_supported": ["client_credentials"],
                            "token_endpoint_auth_methods_supported": ["private_key_jwt"]
                        }))
                    }
                }),
            )
            .route(
                "/token",
                post(move |body: String| {
                    let aud = expected_aud.clone();
                    async move {
                        let form: HashMap<String, String> =
                            url::form_urlencoded::parse(body.as_bytes())
                                .into_owned()
                                .collect();
                        assert_eq!(
                            form.get("grant_type").map(String::as_str),
                            Some("client_credentials")
                        );
                        assert_eq!(
                            form.get("client_assertion_type").map(String::as_str),
                            Some("urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
                        );
                        let assertion = form
                            .get("client_assertion")
                            .expect("missing client_assertion");
                        let parts: Vec<&str> = assertion.split('.').collect();
                        assert_eq!(parts.len(), 3, "client_assertion must be compact JWS");

                        let header_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                            .decode(parts[0])
                            .expect("decode JWT header");
                        let header: serde_json::Value =
                            serde_json::from_slice(&header_bytes).unwrap();
                        assert_eq!(header["alg"], "ES256");
                        assert_eq!(header["typ"], "client-authentication+jwt");

                        let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                            .decode(parts[1])
                            .expect("decode JWT payload");
                        let claims: serde_json::Value =
                            serde_json::from_slice(&payload_bytes).unwrap();
                        assert_eq!(claims["iss"], "jwt-bot");
                        assert_eq!(claims["sub"], "jwt-bot");
                        assert_eq!(claims["aud"], aud);
                        assert!(claims["jti"].as_str().is_some_and(|s| !s.is_empty()));
                        assert!(claims["exp"].as_i64().is_some());

                        let sig_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                            .decode(parts[2])
                            .expect("decode JWS signature");
                        assert!(!sig_bytes.is_empty(), "JWS signature must be non-empty");

                        Json(serde_json::json!({
                            "access_token": "jwt_tok_live_555",
                            "token_type": "Bearer",
                            "expires_in": 3600
                        }))
                    }
                }),
            );
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = TempDir::new().unwrap();
        let paths = AppPaths::resolve(Some(dir.path().to_path_buf()));
        let key_path = dir.path().join("client.pem");
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();

        let choice = CredentialStoreChoice::EncryptedFile(EncryptedKeySource::Passphrase(
            RedactedSecret::new("jwt-pass"),
        ));
        let backend: Arc<dyn CredentialBackend> = Arc::new(EncryptedFileBackend::new(
            paths.clone(),
            EncryptedKeySource::Passphrase(RedactedSecret::new("jwt-pass")),
        ));
        let sessions = SessionStore::new(paths.clone());

        let args = AuthLoginArgs {
            server: base_url.clone(),
            profile: "jwt-ci".into(),
            grant: AuthGrant::ClientCredentials,
            provider: None,
            token_stdin: false,
            scope: Some("tools:read".into()),
            client_id: Some("jwt-bot".into()),
            client_secret_stdin: false,
            client_key: Some(key_path),
            client_key_alg: "ES256".into(),
            client_metadata_url: None,
            client_name: "tea-mcp".into(),
            token_endpoint: if use_discovery { None } else { Some(token_ep) },
            callback_host: "127.0.0.1".into(),
            callback_port: None,
            progress_jsonl: false,
            redirect_url_stdin: false,
            no_open: false,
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
            AuthLoginSecrets {
                client_secret: None,
                bearer_token: None,
            },
            false,
        )
        .await
        .expect("private_key_jwt login must succeed");
        assert_eq!(meta.profile, "jwt-ci");
        assert_eq!(meta.grant, "client-credentials");
        if use_discovery {
            assert!(discovery_hits.load(Ordering::SeqCst) >= 1);
        } else {
            assert_eq!(discovery_hits.load(Ordering::SeqCst), 0);
        }

        let raw = std::fs::read_to_string(paths.encrypted_credentials_file()).unwrap();
        assert!(!raw.contains("jwt_tok_live_555"));

        let mgr = build_runtime_auth_manager(&base_url, "jwt-ci", &paths, backend, false, None)
            .await
            .unwrap()
            .expect("manager loaded");
        assert_eq!(mgr.get_access_token().await.unwrap(), "jwt_tok_live_555");

        srv.abort();
    }
}

#[tokio::test]
async fn bind_oauth_callback_listener_enforces_loopback_and_brackets_ipv6() {
    let make_args = |host: &str| AuthLoginArgs {
        server: "https://mcp.example.com".into(),
        profile: "default".into(),
        grant: AuthGrant::AuthorizationCode,
        provider: None,
        token_stdin: false,
        scope: None,
        client_id: None,
        client_secret_stdin: false,
        client_key: None,
        client_key_alg: "RS256".into(),
        client_metadata_url: None,
        client_name: "tea-mcp".into(),
        token_endpoint: None,
        callback_host: host.into(),
        callback_port: None,
        progress_jsonl: false,
        redirect_url_stdin: false,
        no_open: false,
    };

    for non_loopback in ["0.0.0.0", "192.168.1.5", "evil.example.com"] {
        let err = bind_oauth_callback_listener(&make_args(non_loopback))
            .await
            .expect_err(&format!("non-loopback `{non_loopback}` must be rejected"));
        assert_eq!(err.exit.as_u8(), 1, "host {non_loopback}: {err}");
    }

    for loopback in ["127.0.0.1", "localhost", "::1", "[::1]"] {
        let res = bind_oauth_callback_listener(&make_args(loopback)).await;
        // Skip IPv6 bind only if the host OS has IPv6 loopback disabled.
        let (listener, redirect_uri) = match res {
            Ok(pair) => pair,
            Err(err)
                if matches!(loopback, "::1" | "[::1]")
                    && (err.message.contains("Cannot assign requested address")
                        || err.message.contains("Address family not supported")) =>
            {
                continue;
            }
            Err(err) => panic!("loopback `{loopback}` must bind cleanly: {err}"),
        };
        let parsed = Url::parse(&redirect_uri)
            .unwrap_or_else(|e| panic!("redirect_uri `{redirect_uri}` must be a valid URL: {e}"));
        assert_eq!(parsed.scheme(), "http");
        assert_eq!(parsed.path(), "/callback");
        if matches!(loopback, "::1" | "[::1]") {
            assert!(
                redirect_uri.starts_with("http://[::1]:"),
                "IPv6 redirect_uri must bracket host: {redirect_uri}"
            );
        }
        drop(listener);
    }
}

#[test]
fn parse_redirect_url_query_extracts_oauth_params_and_rejects_empty_or_malformed() {
    let ok = parse_redirect_url_query(
        "http://127.0.0.1:43210/callback?code=abc123&state=csrf99&iss=https%3A%2F%2Fauth.example.com\n",
    )
    .expect("valid redirect url");
    assert_eq!(ok.code.as_deref(), Some("abc123"));
    assert_eq!(ok.state.as_deref(), Some("csrf99"));
    assert_eq!(ok.iss.as_deref(), Some("https://auth.example.com"));
    assert!(ok.error.is_none());

    let err_empty = parse_redirect_url_query("   \n").expect_err("empty cancels");
    assert_eq!(err_empty.exit.as_u8(), 130);

    let err_bad = parse_redirect_url_query("not-a-url").expect_err("malformed fails auth");
    assert_eq!(err_bad.exit.as_u8(), 4);
}

#[test]
fn mediated_prompt_gate_honors_ci_and_no_prompt() {
    let piped_normal = PromptGate {
        stdin_tty: false,
        stdout_tty: false,
        no_prompt: false,
        ci: false,
    };
    assert!(!piped_normal.allow_interactive());
    assert!(piped_normal.allow_mediated_interactive(true));
    assert!(!piped_normal.allow_mediated_interactive(false));

    let piped_ci = PromptGate {
        ci: true,
        ..piped_normal
    };
    assert!(!piped_ci.allow_mediated_interactive(true));

    let piped_no_prompt = PromptGate {
        no_prompt: true,
        ..piped_normal
    };
    assert!(!piped_no_prompt.allow_mediated_interactive(true));
}

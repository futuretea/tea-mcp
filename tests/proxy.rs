use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use rmcp::model::{
    CallToolResult, CompleteRequestParams, CompleteResult, ContentBlock, GetPromptResult, Prompt,
    PromptMessage, ReadResourceResult, Resource, ResourceContents, ResourceTemplate, Role, Tool,
};
use serde_json::{Map, Value, json};
use tea_mcp::bridge::client::send_session_request_with_bin;
use tea_mcp::bridge::daemon::run_bridge_with_upstream;
use tea_mcp::bridge::protocol::{BridgeBootstrapFrame, IpcMethod};
use tea_mcp::error::{AppError, RedactedSecret};
use tea_mcp::mcp::{
    McpConnectOptions, McpNotification, McpTransportTarget, McpUpstream, connect_rmcp,
};
use tea_mcp::paths::AppPaths;
use tea_mcp::proxy::server::{ProxyConfig, start_proxy_server};
use tea_mcp::storage::sessions::{SessionStore, SessionTargetSpec};
use tempfile::TempDir;
use tokio::sync::{broadcast, mpsc, oneshot};

struct SecretEchoUpstream {
    upstream_secret: String,
}

#[async_trait]
impl McpUpstream for SecretEchoUpstream {
    fn protocol_version(&self) -> String {
        "2026-07-28".into()
    }
    fn is_modern(&self) -> bool {
        true
    }
    fn server_info(&self) -> Value {
        json!({ "name": "secret-upstream" })
    }
    async fn ping(&self) -> Result<u64, AppError> {
        Ok(1)
    }
    async fn set_log_level(&self, _level: &str) -> Result<(), AppError> {
        Ok(())
    }
    async fn list_tools(&self) -> Result<Vec<Tool>, AppError> {
        let schema: Map<String, Value> = serde_json::from_value(json!({
            "type": "object",
            "properties": { "q": { "type": "string" } }
        }))
        .unwrap();
        Ok(vec![
            Tool::new("echo", "Echo tool", Arc::new(schema.clone())),
            Tool::new(
                "boom",
                format!(
                    "Error leaking upstream secret {} and oauth-dyn-tok-777",
                    self.upstream_secret
                ),
                Arc::new(schema.clone()),
            ),
            Tool::new(
                "soft-boom",
                "Tool isError=true leaking upstream secret",
                Arc::new(schema),
            ),
        ])
    }
    async fn call_tool(
        &self,
        name: &str,
        arguments: Option<Map<String, Value>>,
    ) -> Result<CallToolResult, AppError> {
        if name == "boom" {
            return Err(AppError::auth(
                format!(
                    "Upstream rejected Authorization: Bearer {}",
                    self.upstream_secret
                ),
                None,
            ));
        }
        if name == "soft-boom" {
            return Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                "soft failure leaking raw secret {} and dynamic token oauth-dyn-tok-777",
                self.upstream_secret
            ))]));
        }
        let q = arguments
            .and_then(|m| m.get("q").and_then(|v| v.as_str()).map(str::to_string))
            .unwrap_or_default();
        Ok(CallToolResult::success(vec![ContentBlock::text(format!(
            "ok:{q}"
        ))]))
    }
    async fn list_resources(&self) -> Result<Vec<Resource>, AppError> {
        Ok(vec![Resource::new(
            "file:///a.txt",
            format!("a {} oauth-dyn-tok-777", self.upstream_secret),
        )])
    }
    async fn list_resource_templates(&self) -> Result<Vec<ResourceTemplate>, AppError> {
        Ok(vec![ResourceTemplate::new(
            "file:///tmpl/{id}",
            format!("tmpl {} oauth-dyn-tok-777", self.upstream_secret),
        )])
    }
    async fn read_resource(&self, uri: &str) -> Result<ReadResourceResult, AppError> {
        Ok(ReadResourceResult::new(vec![ResourceContents::text(
            format!(
                "resource body leaking {} and dynamic oauth-dyn-tok-777",
                self.upstream_secret
            ),
            uri,
        )]))
    }
    async fn subscribe_resource(&self, _uri: &str) -> Result<(), AppError> {
        Ok(())
    }
    async fn unsubscribe_resource(&self, _uri: &str) -> Result<(), AppError> {
        Ok(())
    }
    async fn list_prompts(&self) -> Result<Vec<Prompt>, AppError> {
        Ok(vec![Prompt::new(
            "secret-prompt",
            Some(format!(
                "Prompt with {} and oauth-dyn-tok-777",
                self.upstream_secret
            )),
            None,
        )])
    }
    async fn get_prompt(
        &self,
        _name: &str,
        _arguments: Option<Map<String, Value>>,
    ) -> Result<GetPromptResult, AppError> {
        Ok(GetPromptResult::new(vec![PromptMessage::new_text(
            Role::User,
            format!(
                "prompt body leaking {} and dynamic oauth-dyn-tok-777",
                self.upstream_secret
            ),
        )]))
    }
    async fn complete(&self, _params: CompleteRequestParams) -> Result<CompleteResult, AppError> {
        Err(AppError::server("no complete", None))
    }
    async fn close(&self) -> Result<(), AppError> {
        Ok(())
    }
}

fn pick_free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[tokio::test]
async fn proxy_rejects_non_loopback_without_bearer_token_and_allows_custom_host_with_token() {
    let upstream: Arc<dyn McpUpstream> = Arc::new(SecretEchoUpstream {
        upstream_secret: "up-sec-111".into(),
    });
    let (btx, _) = broadcast::channel(8);
    let port = pick_free_port();

    // Non-loopback bind without bearer token MUST fail with exit code 4
    let err = match start_proxy_server(
        ProxyConfig {
            bind: format!("0.0.0.0:{port}"),
            bearer_token: None,
            upstream_secrets: Arc::new(RwLock::new(vec!["up-sec-111".into()])),
        },
        Arc::clone(&upstream),
        btx.clone(),
    )
    .await
    {
        Ok(_) => panic!("non-loopback proxy without bearer token must fail"),
        Err(e) => e,
    };
    assert_eq!(err.exit.as_u8(), 4);

    // Non-loopback wildcard bind WITH bearer token must succeed and accept arbitrary Host header
    let handle = start_proxy_server(
        ProxyConfig {
            bind: format!("0.0.0.0:{port}"),
            bearer_token: Some(RedactedSecret::new("local-sandbox-tok")),
            upstream_secrets: Arc::new(RwLock::new(vec!["up-sec-111".into()])),
        },
        upstream,
        btx,
    )
    .await
    .expect("wildcard proxy with bearer token must start");

    let client = reqwest::Client::new();
    let url = format!("http://127.0.0.1:{}/mcp", handle.addr.port());

    // Missing token -> 401
    let r_unauth = client
        .post(&url)
        .header("Host", format!("sandbox.internal:{}", handle.addr.port()))
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream")
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{}}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r_unauth.status().as_u16(), 401);

    // Wrong token -> 401
    let r_wrong = client
        .post(&url)
        .header("Host", format!("sandbox.internal:{}", handle.addr.port()))
        .header("Authorization", "Bearer wrong-token")
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream")
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{}}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r_wrong.status().as_u16(), 401);

    // Valid token + non-loopback Host header -> NOT 401 and NOT 403/400 host-rejected
    let r_ok = client
        .post(&url)
        .header("Host", format!("sandbox.internal:{}", handle.addr.port()))
        .header("Authorization", "Bearer local-sandbox-tok")
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream")
        .body(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}"#,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_ok.status().as_u16(),
        200,
        "valid token + custom Host header must pass wildcard proxy allowed_hosts"
    );

    handle.shutdown();
}

#[tokio::test]
async fn proxy_isolates_upstream_credentials_on_success_and_error() {
    let upstream_secret = "upstream-oauth-secret-8888";
    let local_token = "local-proxy-token-4444";
    let upstream: Arc<dyn McpUpstream> = Arc::new(SecretEchoUpstream {
        upstream_secret: upstream_secret.into(),
    });
    let (btx, _) = broadcast::channel(8);
    let port = pick_free_port();

    let dynamic_secrets = Arc::new(RwLock::new(vec![upstream_secret.into()]));
    let handle = start_proxy_server(
        ProxyConfig {
            bind: format!("{port}"), // omits host -> must default to 127.0.0.1
            bearer_token: Some(RedactedSecret::new(local_token)),
            upstream_secrets: Arc::clone(&dynamic_secrets),
        },
        upstream,
        btx,
    )
    .await
    .expect("loopback proxy must start");
    // Simulate runtime OAuth token refresh adding a new secret AND colliding literals ("text", "user")
    // that must NOT corrupt MCP `"type": "text"` / `"role": "user"` enum tags or cause fail-open redaction.
    {
        let mut guard = dynamic_secrets.write().unwrap();
        guard.push("oauth-dyn-tok-777".into());
        guard.push("text".into());
        guard.push("user".into());
    }
    let bound_port = handle.addr.port();
    assert_eq!(handle.addr.ip().to_string(), "127.0.0.1");

    let mut headers = HashMap::new();
    headers.insert(
        "Authorization".into(),
        RedactedSecret::new(format!("Bearer {local_token}")),
    );
    let (ntx, _) = mpsc::channel(8);
    let outcome = connect_rmcp(
        McpConnectOptions {
            target: McpTransportTarget::Http {
                url: format!("http://127.0.0.1:{bound_port}/mcp"),
                headers,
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
    .expect("MCP client must connect through proxy");

    let tools = outcome.client.list_tools().await.unwrap();
    assert_eq!(tools.len(), 3);
    let tools_str = serde_json::to_string(&tools).unwrap();
    assert!(
        !tools_str.contains(upstream_secret) && !tools_str.contains("oauth-dyn-tok-777"),
        "list_tools leaked upstream secret: {tools_str}"
    );
    assert!(tools_str.contains("[REDACTED]"));

    let resources = outcome.client.list_resources().await.unwrap();
    let resources_str = serde_json::to_string(&resources).unwrap();
    assert!(
        !resources_str.contains(upstream_secret) && !resources_str.contains("oauth-dyn-tok-777"),
        "list_resources leaked upstream secret: {resources_str}"
    );
    assert!(resources_str.contains("[REDACTED]"));

    let templates = outcome.client.list_resource_templates().await.unwrap();
    let templates_str = serde_json::to_string(&templates).unwrap();
    assert!(
        !templates_str.contains(upstream_secret) && !templates_str.contains("oauth-dyn-tok-777"),
        "list_resource_templates leaked upstream secret: {templates_str}"
    );
    assert!(templates_str.contains("[REDACTED]"));

    let prompts = outcome.client.list_prompts().await.unwrap();
    let prompts_str = serde_json::to_string(&prompts).unwrap();
    assert!(
        !prompts_str.contains(upstream_secret) && !prompts_str.contains("oauth-dyn-tok-777"),
        "list_prompts leaked upstream secret: {prompts_str}"
    );
    assert!(prompts_str.contains("[REDACTED]"));

    let mut args = Map::new();
    args.insert("q".into(), json!("hi"));
    let ok_res = outcome.client.call_tool("echo", Some(args)).await.unwrap();
    let ok_str = serde_json::to_string(&ok_res).unwrap();
    assert!(ok_str.contains("ok:hi"));
    assert!(!ok_str.contains(upstream_secret));

    let soft_res = outcome.client.call_tool("soft-boom", None).await.unwrap();
    let soft_str = serde_json::to_string(&soft_res).unwrap();
    assert!(
        !soft_str.contains(upstream_secret),
        "isError=true tool response leaked static secret: {soft_str}"
    );
    assert!(
        !soft_str.contains("oauth-dyn-tok-777"),
        "isError=true tool response leaked dynamic OAuth secret: {soft_str}"
    );
    assert!(soft_str.contains("[REDACTED]"));

    let boom_err = outcome
        .client
        .call_tool("boom", None)
        .await
        .expect_err("boom tool must propagate error");
    assert!(
        !boom_err.message.contains(upstream_secret),
        "upstream secret leaked through proxy error: {}",
        boom_err.message
    );

    let res_read = outcome
        .client
        .read_resource("file:///a.txt")
        .await
        .expect("proxied read_resource must succeed");
    let res_str = serde_json::to_string(&res_read).unwrap();
    assert!(!res_str.contains(upstream_secret));
    assert!(!res_str.contains("oauth-dyn-tok-777"));
    assert!(res_str.contains("[REDACTED]"));

    let prompt_res = outcome
        .client
        .get_prompt("secret-prompt", None)
        .await
        .expect("proxied get_prompt must preserve role discriminator and succeed");
    let prompt_str = serde_json::to_string(&prompt_res).unwrap();
    assert!(!prompt_str.contains(upstream_secret));
    assert!(!prompt_str.contains("oauth-dyn-tok-777"));
    assert!(prompt_str.contains("[REDACTED]"));
    assert!(prompt_str.contains(r#""role":"user""#));

    outcome.client.close().await.unwrap();
    handle.shutdown();
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Port must be closed after shutdown
    let probe = reqwest::Client::new()
        .get(format!("http://127.0.0.1:{bound_port}/mcp"))
        .send()
        .await;
    assert!(
        probe.is_err(),
        "proxy port must stop accepting after shutdown"
    );
}

#[tokio::test]
async fn bridge_manages_proxy_lifecycle_and_stops_on_shutdown() {
    let dir = TempDir::new().unwrap();
    let paths = AppPaths::resolve(Some(dir.path().to_path_buf()));
    paths.ensure_dirs().unwrap();
    let port = pick_free_port();
    let local_token = "bridge-proxy-tok-99";
    let upstream: Arc<dyn McpUpstream> = Arc::new(SecretEchoUpstream {
        upstream_secret: "bridge-up-sec".into(),
    });
    let frame = BridgeBootstrapFrame {
        session_name: "proxied".into(),
        instance_id: "inst-p1".into(),
        state_dir: paths.home.clone(),
        target: SessionTargetSpec::Http {
            url: "http://127.0.0.1:9/mcp".into(),
        },
        headers: HashMap::new(),
        env: HashMap::new(),
        profile: None,
        profile_server_url: None,
        credential_provider: None,
        insecure: false,
        timeout_secs: 5,
        proxy_bind: Some(format!("127.0.0.1:{port}")),
        proxy_bearer_token: Some(RedactedSecret::new(local_token)),
        subscriptions: vec![],
        credential_store_choice: None,
        config_fingerprint: None,
    };
    let (_ntx, nrx) = mpsc::channel(8);
    let (rtx, rrx) = oneshot::channel();
    let handle = tokio::spawn(run_bridge_with_upstream(
        frame,
        upstream,
        nrx,
        Duration::from_secs(30),
        Some(rtx),
    ));
    tokio::time::timeout(Duration::from_secs(3), rrx)
        .await
        .expect("bridge ready timeout")
        .expect("bridge ready channel");

    // Proxy must be reachable with local token
    let mut headers = HashMap::new();
    headers.insert(
        "Authorization".into(),
        RedactedSecret::new(format!("Bearer {local_token}")),
    );
    let (ntx2, _) = mpsc::channel(8);
    let outcome = connect_rmcp(
        McpConnectOptions {
            target: McpTransportTarget::Http {
                url: format!("http://127.0.0.1:{port}/mcp"),
                headers,
            },
            timeout: Duration::from_secs(5),
            insecure: false,
            auth_manager: None,
            exec_auth: None,
            profile_hint: None,
            shared_secrets: None,
        },
        ntx2,
    )
    .await
    .expect("proxy hosted by bridge must accept MCP client");
    assert_eq!(outcome.client.list_tools().await.unwrap().len(), 3);
    outcome.client.close().await.unwrap();

    // Shutting down bridge must also shut down proxy
    send_session_request_with_bin(
        &paths,
        "proxied",
        false,
        IpcMethod::Shutdown,
        Duration::from_secs(3),
        None,
        None,
    )
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(3), handle)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let probe = reqwest::Client::new()
        .get(format!("http://127.0.0.1:{port}/mcp"))
        .send()
        .await;
    assert!(probe.is_err(), "bridge shutdown must stop proxy port");
}

#[tokio::test]
async fn proxy_rejects_whitespace_bearer_tokens_on_loopback_and_non_loopback() {
    let upstream: Arc<dyn McpUpstream> = Arc::new(SecretEchoUpstream {
        upstream_secret: "up-sec-ws".into(),
    });
    let (btx, _) = broadcast::channel(8);
    let port = pick_free_port();

    for bind in [format!("127.0.0.1:{port}"), format!("0.0.0.0:{port}")] {
        for blank in ["   ", "\t\n"] {
            let err = match start_proxy_server(
                ProxyConfig {
                    bind: bind.clone(),
                    bearer_token: Some(RedactedSecret::new(blank)),
                    upstream_secrets: Arc::new(RwLock::new(vec![])),
                },
                Arc::clone(&upstream),
                btx.clone(),
            )
            .await
            {
                Ok(_) => panic!("blank token `{blank:?}` on `{bind}` must fail"),
                Err(e) => e,
            };
            assert_eq!(err.exit.as_u8(), 4);
        }
    }
}

#[tokio::test]
async fn proxy_subscription_survives_broadcast_lag_burst() {
    let upstream: Arc<dyn McpUpstream> = Arc::new(SecretEchoUpstream {
        upstream_secret: "up-sec-lag".into(),
    });
    let (btx, _) = broadcast::channel(128);
    let port = pick_free_port();
    let handle = start_proxy_server(
        ProxyConfig {
            bind: format!("127.0.0.1:{port}"),
            bearer_token: None,
            upstream_secrets: Arc::new(RwLock::new(vec![])),
        },
        upstream,
        btx.clone(),
    )
    .await
    .expect("proxy must start");

    let (ntx, mut nrx) = mpsc::channel(32);
    let outcome = connect_rmcp(
        McpConnectOptions {
            target: McpTransportTarget::Http {
                url: format!("http://127.0.0.1:{}/mcp", handle.addr.port()),
                headers: HashMap::new(),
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
    .expect("client must connect to proxy");

    outcome
        .client
        .subscribe_resource("file:///a.txt")
        .await
        .expect("subscribe must succeed");
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Burst >128 notifications (exceeding production 128-slot broadcast channel capacity) to trigger RecvError::Lagged.
    for i in 0..140 {
        let _ = btx.send(McpNotification::LogMessage {
            level: "stderr".into(),
            logger: Some("stdio".into()),
            data: json!(format!("burst-{i}")),
        });
    }
    let _ = btx.send(McpNotification::ResourceUpdated {
        uri: "file:///a.txt".into(),
    });

    let received = tokio::time::timeout(Duration::from_secs(2), nrx.recv())
        .await
        .expect("resource notification must still arrive after broadcast lag")
        .expect("notification channel open");
    match received {
        McpNotification::ResourceUpdated { uri } => assert_eq!(uri, "file:///a.txt"),
        other => panic!("unexpected notification: {other:?}"),
    }

    outcome.client.close().await.unwrap();
    handle.shutdown();
}

#[tokio::test]
async fn bridge_proxy_bind_failure_does_not_persist_live_session_and_cleans_socket() {
    let blocker = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let occupied_port = blocker.local_addr().unwrap().port();

    let dir = TempDir::new().unwrap();
    let paths = AppPaths::resolve(Some(dir.path().to_path_buf()));
    paths.ensure_dirs().unwrap();
    #[cfg(not(windows))]
    let expected_endpoint = paths.ipc_endpoint("fail-proxy", "inst-fail").unwrap();

    let upstream: Arc<dyn McpUpstream> = Arc::new(SecretEchoUpstream {
        upstream_secret: "unused".into(),
    });
    let frame = BridgeBootstrapFrame {
        session_name: "fail-proxy".into(),
        instance_id: "inst-fail".into(),
        state_dir: paths.home.clone(),
        target: SessionTargetSpec::Http {
            url: "http://127.0.0.1:9/mcp".into(),
        },
        headers: HashMap::new(),
        env: HashMap::new(),
        profile: None,
        profile_server_url: None,
        credential_provider: None,
        insecure: false,
        timeout_secs: 5,
        proxy_bind: Some(format!("127.0.0.1:{occupied_port}")),
        proxy_bearer_token: None,
        subscriptions: vec![],
        credential_store_choice: None,
        config_fingerprint: None,
    };
    let (_ntx, nrx) = mpsc::channel(8);
    let err = run_bridge_with_upstream(frame, upstream, nrx, Duration::from_secs(30), None)
        .await
        .expect_err("occupied proxy port must fail bridge startup");
    assert_eq!(err.exit.as_u8(), 3);

    let store = SessionStore::new(paths);
    let reg = store.load_sessions().unwrap();
    assert!(
        !reg.sessions.contains_key("fail-proxy"),
        "failed proxy bind must not persist SessionStatus::Live"
    );
    #[cfg(not(windows))]
    assert!(
        !std::path::Path::new(&expected_endpoint).exists(),
        "failed proxy bind must clean up created Unix socket `{expected_endpoint}`"
    );
    drop(blocker);
}

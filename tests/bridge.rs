use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::Response;
use rmcp::handler::server::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, CompleteRequestParams, CompleteResult,
    ContentBlock, ErrorData as McpError, GetPromptResult, ListResourcesResult, ListToolsResult,
    Prompt, ProtocolVersion, ReadResourceRequestParams, ReadResourceResponse, ReadResourceResult,
    Resource, ResourceContents, ResourceTemplate, ServerCapabilities, ServerConfig,
    SubscriptionFilter, Tool,
};
use rmcp::service::{RequestContext, RoleServer, SubscriptionContext};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use serde_json::{Map, Value, json};
use tea_mcp::bridge::client::{send_session_request_with_bin, spawn_bridge_detached_with_bin};
use tea_mcp::bridge::daemon::run_bridge_with_upstream;
use tea_mcp::bridge::protocol::{BridgeBootstrapFrame, IpcMethod};
use tea_mcp::cli::args::{CredentialStoreChoice, EncryptedKeySource};
use tea_mcp::error::{AppError, RedactedSecret};
use tea_mcp::mcp::McpUpstream;
use tea_mcp::paths::AppPaths;
use tea_mcp::storage::credentials::{
    CredentialBackend, SessionSecretBundle, build_credential_backend, session_slot,
};
use tea_mcp::storage::sessions::{SessionStore, SessionTargetSpec, is_bridge_alive};
use tempfile::TempDir;
use tokio::sync::{RwLock, broadcast, mpsc, oneshot};

#[derive(Clone, Copy)]
enum FaultMode {
    DisconnectOnCall,
    SleepOnCall(Duration),
    Healthy,
}

struct FaultyUpstream {
    mode: FaultMode,
    call_count: Arc<AtomicUsize>,
    close_called: Arc<AtomicBool>,
}

#[async_trait]
impl McpUpstream for FaultyUpstream {
    fn protocol_version(&self) -> String {
        "2026-07-28".into()
    }
    fn is_modern(&self) -> bool {
        true
    }
    fn server_info(&self) -> Value {
        json!({ "name": "faulty-mock" })
    }
    async fn ping(&self) -> Result<u64, AppError> {
        Ok(1)
    }
    async fn set_log_level(&self, _level: &str) -> Result<(), AppError> {
        Ok(())
    }
    async fn list_tools(&self) -> Result<Vec<Tool>, AppError> {
        Ok(vec![])
    }
    async fn call_tool(
        &self,
        _name: &str,
        _arguments: Option<Map<String, Value>>,
    ) -> Result<CallToolResult, AppError> {
        self.call_count.fetch_add(1, Ordering::SeqCst);
        match self.mode {
            FaultMode::DisconnectOnCall => Err(AppError::network(
                "transport",
                "simulated server disconnect mid tool call",
                false,
                Some("Check `tea-mcp session logs`.".into()),
            )),
            FaultMode::SleepOnCall(dur) => {
                tokio::time::sleep(dur).await;
                Ok(CallToolResult::success(vec![ContentBlock::text("late")]))
            }
            FaultMode::Healthy => Ok(CallToolResult::success(vec![ContentBlock::text("ok")])),
        }
    }
    async fn list_resources(&self) -> Result<Vec<Resource>, AppError> {
        Ok(vec![])
    }
    async fn list_resource_templates(&self) -> Result<Vec<ResourceTemplate>, AppError> {
        Ok(vec![])
    }
    async fn read_resource(&self, uri: &str) -> Result<ReadResourceResult, AppError> {
        Ok(ReadResourceResult::new(vec![ResourceContents::text(
            "content", uri,
        )]))
    }
    async fn subscribe_resource(&self, _uri: &str) -> Result<(), AppError> {
        Ok(())
    }
    async fn unsubscribe_resource(&self, _uri: &str) -> Result<(), AppError> {
        Ok(())
    }
    async fn list_prompts(&self) -> Result<Vec<Prompt>, AppError> {
        Ok(vec![])
    }
    async fn get_prompt(
        &self,
        _name: &str,
        _arguments: Option<Map<String, Value>>,
    ) -> Result<GetPromptResult, AppError> {
        Err(AppError::server("unsupported", None))
    }
    async fn complete(&self, _params: CompleteRequestParams) -> Result<CompleteResult, AppError> {
        Err(AppError::server("unsupported", None))
    }
    async fn close(&self) -> Result<(), AppError> {
        self.close_called.store(true, Ordering::SeqCst);
        Ok(())
    }
}

fn make_frame(home: &Path, session: &str, instance_id: &str) -> BridgeBootstrapFrame {
    BridgeBootstrapFrame {
        session_name: session.into(),
        instance_id: instance_id.into(),
        state_dir: home.to_path_buf(),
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
        proxy_bind: None,
        proxy_bearer_token: None,
        subscriptions: vec![],
        credential_store_choice: None,
        config_fingerprint: None,
    }
}

#[tokio::test]
async fn tool_call_disconnect_and_timeout_never_replays() {
    for (mode, timeout_ms) in [
        (FaultMode::DisconnectOnCall, 3000u64),
        (FaultMode::SleepOnCall(Duration::from_secs(2)), 250u64),
    ] {
        let dir = TempDir::new().unwrap();
        let paths = AppPaths::resolve(Some(dir.path().to_path_buf()));
        paths.ensure_dirs().unwrap();
        let call_count = Arc::new(AtomicUsize::new(0));
        let upstream: Arc<dyn McpUpstream> = Arc::new(FaultyUpstream {
            mode,
            call_count: Arc::clone(&call_count),
            close_called: Arc::new(AtomicBool::new(false)),
        });
        let frame = make_frame(dir.path(), "demo", "inst-1");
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

        let err = send_session_request_with_bin(
            &paths,
            "demo",
            false,
            IpcMethod::CallTool {
                name: "create-item".into(),
                arguments: None,
            },
            Duration::from_millis(timeout_ms),
            None,
            None,
        )
        .await
        .expect_err("non-idempotent call failure must error");

        assert_eq!(err.exit.as_u8(), 3);
        assert!(
            !err.retryable,
            "non-idempotent call must never be retryable"
        );
        assert_eq!(
            call_count.load(Ordering::SeqCst),
            1,
            "server must receive exactly 1 call with zero replay"
        );

        let _ = send_session_request_with_bin(
            &paths,
            "demo",
            false,
            IpcMethod::Shutdown,
            Duration::from_secs(2),
            None,
            None,
        )
        .await;
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }
}

#[tokio::test]
async fn stale_bridge_self_exits_without_closing_remote_session() {
    let dir = TempDir::new().unwrap();
    let paths = AppPaths::resolve(Some(dir.path().to_path_buf()));
    paths.ensure_dirs().unwrap();
    let close_called = Arc::new(AtomicBool::new(false));
    let upstream: Arc<dyn McpUpstream> = Arc::new(FaultyUpstream {
        mode: FaultMode::Healthy,
        call_count: Arc::new(AtomicUsize::new(0)),
        close_called: Arc::clone(&close_called),
    });

    let frame = make_frame(dir.path(), "demo", "inst-A");
    let (_ntx, nrx) = mpsc::channel(8);
    let (rtx, rrx) = oneshot::channel();
    let handle = tokio::spawn(run_bridge_with_upstream(
        frame,
        upstream,
        nrx,
        Duration::from_millis(120),
        Some(rtx),
    ));
    tokio::time::timeout(Duration::from_secs(3), rrx)
        .await
        .expect("bridge ready timeout")
        .expect("bridge ready channel");

    // Simulate a newer Bridge taking over the session in sessions.json
    let store = SessionStore::new(paths.clone());
    store
        .update_sessions(|reg| {
            let rec = reg.sessions.get_mut("demo").expect("session registered");
            rec.instance_id = "inst-B".into();
            Ok(())
        })
        .unwrap();

    tokio::time::timeout(Duration::from_secs(3), handle)
        .await
        .expect("stale bridge must exit promptly after takeover")
        .expect("bridge task join")
        .expect("bridge clean self-exit");

    assert!(
        !close_called.load(Ordering::SeqCst),
        "stale bridge must NOT close the remote MCP session"
    );
    let reg = store.load_sessions().unwrap();
    assert_eq!(reg.sessions.get("demo").unwrap().instance_id, "inst-B");
}

#[derive(Clone)]
struct ProtectedMcpServer {
    content: Arc<RwLock<String>>,
    updates: broadcast::Sender<String>,
}

impl ServerHandler for ProtectedMcpServer {
    fn get_info(&self) -> ServerConfig {
        let caps = ServerCapabilities::builder()
            .enable_tools()
            .enable_resources()
            .enable_resources_subscribe()
            .build();
        let mut info = ServerConfig::new(caps);
        info.protocol_version = ProtocolVersion::V_2026_07_28;
        info
    }

    async fn list_tools(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let schema: Map<String, Value> = serde_json::from_value(json!({"type": "object"})).unwrap();
        Ok(ListToolsResult::with_all_items(vec![Tool::new(
            "ping-tool",
            "Test tool",
            Arc::new(schema),
        )]))
    }

    async fn call_tool(
        &self,
        _request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        Ok(CallToolResult::success(vec![ContentBlock::text("pong")]).into())
    }

    async fn list_resources(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        Ok(ListResourcesResult::with_all_items(vec![Resource::new(
            "file:///readme.txt",
            "readme",
        )]))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        let body = self.content.read().await.clone();
        Ok(ReadResourceResult::new(vec![ResourceContents::text(body, request.uri)]).into())
    }

    fn accepted_subscription_filter(
        &self,
        requested: &SubscriptionFilter,
    ) -> Option<SubscriptionFilter> {
        Some(requested.clone())
    }

    async fn listen(&self, subscription: SubscriptionContext) -> Result<(), McpError> {
        let mut rx = self.updates.subscribe();
        loop {
            tokio::select! {
                _ = subscription.cancelled() => break,
                Ok(uri) = rx.recv() => {
                    let _ = subscription.sink().notify_resource_updated(uri).await;
                }
            }
        }
        Ok(())
    }
}

#[tokio::test]
async fn bridge_crash_respawn_reloads_session_secrets_via_stdin_and_syncs_subscriptions() {
    let secret_header = "secret-bridge-header-xyz-777";
    let content = Arc::new(RwLock::new("v1-initial".to_string()));
    let (updates_tx, _) = broadcast::channel(16);
    let server = ProtectedMcpServer {
        content: Arc::clone(&content),
        updates: updates_tx.clone(),
    };
    let service: StreamableHttpService<ProtectedMcpServer, LocalSessionManager> =
        StreamableHttpService::new(
            move || Ok(server.clone()),
            Default::default(),
            StreamableHttpServerConfig::default(),
        );

    let expected_secret = secret_header.to_string();
    let app = Router::new()
        .nest_service("/mcp", service)
        .layer(middleware::from_fn(move |req: Request, next: Next| {
            let expected = expected_secret.clone();
            async move {
                let got = req.headers().get("x-api-key").and_then(|v| v.to_str().ok());
                if got != Some(expected.as_str()) {
                    return Response::builder()
                        .status(StatusCode::UNAUTHORIZED)
                        .body(axum::body::Body::from("missing secret"))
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
    let server_url = format!("http://127.0.0.1:{}/mcp", addr.port());

    let dir = TempDir::new().unwrap();
    let paths = AppPaths::resolve(Some(dir.path().to_path_buf()));
    paths.ensure_dirs().unwrap();
    let bin_path = Path::new(env!("CARGO_BIN_EXE_tea-mcp"));

    let store_choice = CredentialStoreChoice::EncryptedFile(EncryptedKeySource::Passphrase(
        RedactedSecret::new("bridge-test-pass"),
    ));
    let backend: Arc<dyn CredentialBackend> =
        Arc::from(build_credential_backend(paths.clone(), &store_choice));
    let mut bundle = SessionSecretBundle::default();
    bundle
        .headers
        .insert("x-api-key".into(), RedactedSecret::new(secret_header));
    let encoded_bundle = RedactedSecret::new(serde_json::to_string(&bundle).unwrap());
    backend
        .set_secret(&session_slot("demo"), &encoded_bundle)
        .unwrap();

    let mut headers = HashMap::new();
    headers.insert("x-api-key".into(), RedactedSecret::new(secret_header));
    let frame = BridgeBootstrapFrame {
        session_name: "demo".into(),
        instance_id: uuid::Uuid::new_v4().to_string(),
        state_dir: paths.home.clone(),
        target: SessionTargetSpec::Http {
            url: server_url.clone(),
        },
        headers,
        env: HashMap::new(),
        profile: None,
        profile_server_url: None,
        credential_provider: None,
        insecure: false,
        timeout_secs: 10,
        proxy_bind: None,
        proxy_bearer_token: None,
        subscriptions: vec![],
        credential_store_choice: Some(store_choice.clone()),
        config_fingerprint: None,
    };

    let (first_rec, first_pid) =
        spawn_bridge_detached_with_bin(&paths, &frame, Duration::from_secs(10), Some(bin_path))
            .await
            .expect("detached bridge must start");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sock_mode = std::fs::metadata(&first_rec.ipc_endpoint)
            .expect("unix socket must exist")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            sock_mode, 0o600,
            "bridge Unix IPC socket must enforce 0600 permissions"
        );
    }
    #[cfg(windows)]
    let _ = &first_rec;

    // Subscribe to resource and verify initial atomic sync
    let synced_file = dir.path().join("synced.txt");
    send_session_request_with_bin(
        &paths,
        "demo",
        false,
        IpcMethod::SubscribeResource {
            uri: "file:///readme.txt".into(),
            abs_path: synced_file.to_string_lossy().into_owned(),
        },
        Duration::from_secs(5),
        Some(&store_choice),
        Some(bin_path),
    )
    .await
    .expect("subscribe must succeed");
    assert_eq!(std::fs::read_to_string(&synced_file).unwrap(), "v1-initial");

    // Push resource update and verify background atomic overwrite
    *content.write().await = "v2-pushed".into();
    let _ = updates_tx.send("file:///readme.txt".into());
    for _ in 0..40 {
        if std::fs::read_to_string(&synced_file).unwrap_or_default() == "v2-pushed" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(std::fs::read_to_string(&synced_file).unwrap(), "v2-pushed");

    // Force-kill the first bridge process to simulate crash using async Command + bounded lock poll
    #[cfg(unix)]
    {
        let status = tokio::process::Command::new("kill")
            .args(["-9", &first_pid.to_string()])
            .status()
            .await
            .expect("spawn kill");
        assert!(status.success(), "kill -9 {first_pid} failed: {status}");
    }
    #[cfg(windows)]
    {
        let status = tokio::process::Command::new("taskkill")
            .args(["/F", "/PID", &first_pid.to_string()])
            .status()
            .await
            .expect("spawn taskkill");
        assert!(
            status.success(),
            "taskkill /F /PID {first_pid} failed: {status}"
        );
    }
    let first_lock = Path::new(&first_rec.bridge_lock_path);
    for _ in 0..60 {
        if !is_bridge_alive(first_lock) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        !is_bridge_alive(first_lock),
        "killed bridge must release liveness lock"
    );

    // Issue idempotent ListTools: client must reload session:demo secret from CredentialBackend
    // and respawn bridge via stdin bootstrap frame
    let res = send_session_request_with_bin(
        &paths,
        "demo",
        true,
        IpcMethod::ListTools,
        Duration::from_secs(10),
        Some(&store_choice),
        Some(bin_path),
    )
    .await
    .expect("idempotent tool list must auto-respawn crashed bridge with secrets");
    assert!(
        !res.stderr_notices.is_empty(),
        "must emit single-line recovery notice on respawn"
    );
    let tools = res.data.as_array().expect("tools array");
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0]["name"], "ping-tool");

    // Verify secret never leaked into sessions.json or bridge log file
    let sessions_raw = std::fs::read_to_string(paths.sessions_file()).unwrap();
    assert!(!sessions_raw.contains(secret_header));
    let log_raw = std::fs::read_to_string(paths.session_log_file("demo")).unwrap_or_default();
    assert!(!log_raw.contains(secret_header));

    // Clean shutdown
    let _ = send_session_request_with_bin(
        &paths,
        "demo",
        false,
        IpcMethod::Shutdown,
        Duration::from_secs(3),
        Some(&store_choice),
        Some(bin_path),
    )
    .await;
}

use std::borrow::Cow;
use std::path::Path;
use std::process::{Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use axum::Router;
use axum::extract::Request;
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use rmcp::handler::server::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, DiscoverRequestMethod,
    DiscoverResult, ErrorData as McpError, GetPromptRequestParams, GetPromptResponse,
    GetPromptResult, ListPromptsResult, ListResourceTemplatesResult, ListResourcesResult,
    ListToolsResult, PaginatedRequestParams, Prompt, PromptMessage, ProtocolVersion,
    ReadResourceRequestParams, ReadResourceResponse, ReadResourceResult, Resource,
    ResourceContents, ResourceTemplate, ResourceUpdatedNotificationParam, Role, ServerCapabilities,
    ServerConfig, SubscribeRequestParams, SubscriptionFilter, Tool, UnsubscribeRequestParams,
};
use rmcp::service::{RequestContext, RoleServer, SubscriptionContext};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use serde_json::{Map, Value, json};
use tokio::sync::{RwLock, broadcast};

#[derive(Default)]
pub struct CatalogProbe {
    pub discoveries: AtomicUsize,
    pub tool_lists: AtomicUsize,
    pub paginate_tools: AtomicBool,
    pub fail_second_page: AtomicBool,
    pub rendezvous: OnceLock<tokio::sync::Barrier>,
}

impl CatalogProbe {
    async fn on_list(&self) -> Result<(), McpError> {
        if let Some(barrier) = self.rendezvous.get() {
            tokio::time::timeout(std::time::Duration::from_secs(5), barrier.wait())
                .await
                .map_err(|_| McpError::internal_error("Catalog reads did not overlap", None))?;
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct E2eMcpServer {
    pub modern: bool,
    pub catalog: Arc<CatalogProbe>,
    pub resource_body: Arc<RwLock<String>>,
    pub updates: broadcast::Sender<String>,
    pub create_item_calls: Arc<AtomicUsize>,
    pub subscribed_legacy: Arc<AtomicBool>,
    pub leak_secret_on_boom: Option<String>,
}

impl ServerHandler for E2eMcpServer {
    #[allow(deprecated)]
    fn get_info(&self) -> ServerConfig {
        let caps = ServerCapabilities::builder()
            .enable_tools()
            .enable_resources()
            .enable_resources_subscribe()
            .enable_prompts()
            .enable_logging()
            .build();
        let mut info = ServerConfig::new(caps);
        info.protocol_version = if self.modern {
            ProtocolVersion::V_2026_07_28
        } else {
            ProtocolVersion::V_2025_11_25
        };
        info.instructions = Some("Search docs and manage demo items.".into());
        info
    }

    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        if self.modern {
            Cow::Borrowed(ProtocolVersion::KNOWN_VERSIONS)
        } else {
            Cow::Borrowed(ProtocolVersion::known_up_to(&ProtocolVersion::V_2025_11_25))
        }
    }

    async fn discover(
        &self,
        _context: RequestContext<RoleServer>,
    ) -> Result<DiscoverResult, McpError> {
        self.catalog.discoveries.fetch_add(1, Ordering::SeqCst);
        if self.modern {
            Ok(DiscoverResult::from_server_info(
                self.supported_protocol_versions().into_owned(),
                self.get_info(),
            ))
        } else {
            Err(McpError::method_not_found::<DiscoverRequestMethod>())
        }
    }

    async fn list_tools(
        &self,
        request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        self.catalog.tool_lists.fetch_add(1, Ordering::SeqCst);
        self.catalog.on_list().await?;
        let search_schema: Map<String, Value> = serde_json::from_value(json!({
            "type": "object",
            "properties": { "query": { "type": "string" } },
            "required": ["query"]
        }))
        .unwrap();
        let item_schema: Map<String, Value> = serde_json::from_value(json!({
            "type": "object",
            "properties": { "name": { "type": "string" } },
            "required": ["name"]
        }))
        .unwrap();
        let mut page = ListToolsResult::with_all_items(vec![
            Tool::new(
                "search-docs",
                "Search documentation",
                Arc::new(search_schema),
            ),
            Tool::new(
                "create-item",
                "Create a non-idempotent item",
                Arc::new(item_schema),
            ),
            Tool::new("boom", "Returns upstream error", Arc::new(Map::new())),
            Tool::new(
                "soft-error",
                "Returns remote MCP tool result with isError=true",
                Arc::new(Map::new()),
            ),
        ]);
        if self.catalog.paginate_tools.load(Ordering::SeqCst) {
            match request.and_then(|params| params.cursor).as_deref() {
                None => {
                    page.tools.truncate(1);
                    page.next_cursor = Some(String::new());
                }
                Some("") if self.catalog.fail_second_page.load(Ordering::SeqCst) => {
                    return Err(McpError::internal_error("second page failed", None));
                }
                Some("") => {
                    page.tools.remove(0);
                }
                Some(_) => return Err(McpError::invalid_params("unexpected cursor", None)),
            }
        }
        Ok(page)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        match request.name.as_ref() {
            "search-docs" => {
                let q = request
                    .arguments
                    .and_then(|m| m.get("query").and_then(|v| v.as_str()).map(str::to_string))
                    .unwrap_or_default();
                Ok(
                    CallToolResult::success(vec![ContentBlock::text(format!("docs-hit:{q}"))])
                        .into(),
                )
            }
            "create-item" => {
                self.create_item_calls.fetch_add(1, Ordering::SeqCst);
                Ok(CallToolResult::success(vec![ContentBlock::text("created")]).into())
            }
            "boom" => {
                let msg = match &self.leak_secret_on_boom {
                    Some(sec) => format!("Upstream 500 echoing secret {sec}"),
                    None => "Upstream 500 boom".into(),
                };
                Err(McpError::internal_error(msg, None))
            }
            "soft-error" => {
                Ok(CallToolResult::error(vec![ContentBlock::text("domain tool failure")]).into())
            }
            other => Err(McpError::invalid_params(
                format!("unknown tool {other}"),
                None,
            )),
        }
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        self.catalog.on_list().await?;
        Ok(ListResourcesResult::with_all_items(vec![Resource::new(
            "file:///readme.txt",
            "readme",
        )]))
    }

    async fn list_resource_templates(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourceTemplatesResult, McpError> {
        Ok(ListResourceTemplatesResult::with_all_items(vec![
            ResourceTemplate::new("file:///{path}", "file-template"),
        ]))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        let body = self.resource_body.read().await.clone();
        Ok(ReadResourceResult::new(vec![ResourceContents::text(body, request.uri)]).into())
    }

    async fn list_prompts(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListPromptsResult, McpError> {
        self.catalog.on_list().await?;
        Ok(ListPromptsResult::with_all_items(vec![Prompt::new(
            "greet",
            Some("Greet someone"),
            None,
        )]))
    }

    async fn get_prompt(
        &self,
        request: GetPromptRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<GetPromptResponse, McpError> {
        let who = request
            .arguments
            .and_then(|m| m.get("name").and_then(|v| v.as_str()).map(str::to_string))
            .unwrap_or_else(|| "world".into());
        Ok(GetPromptResult::new(vec![PromptMessage::new_text(
            Role::User,
            format!("Hello, {who}!"),
        )])
        .into())
    }

    #[allow(deprecated)]
    async fn set_level(
        &self,
        _request: rmcp::model::SetLevelRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<(), McpError> {
        Ok(())
    }

    fn accepted_subscription_filter(
        &self,
        requested: &SubscriptionFilter,
    ) -> Option<SubscriptionFilter> {
        if self.modern {
            Some(requested.clone())
        } else {
            None
        }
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

    async fn subscribe(
        &self,
        request: SubscribeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<(), McpError> {
        self.subscribed_legacy.store(true, Ordering::SeqCst);
        let mut rx = self.updates.subscribe();
        let peer = context.peer.clone();
        let target_uri = request.uri;
        let active = Arc::clone(&self.subscribed_legacy);
        tokio::spawn(async move {
            while active.load(Ordering::SeqCst) {
                if let Ok(uri) = rx.recv().await
                    && uri == target_uri
                {
                    let _ = peer
                        .notify_resource_updated(ResourceUpdatedNotificationParam::new(uri))
                        .await;
                }
            }
        });
        Ok(())
    }

    async fn unsubscribe(
        &self,
        _request: UnsubscribeRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<(), McpError> {
        self.subscribed_legacy.store(false, Ordering::SeqCst);
        Ok(())
    }
}

pub struct SpawnedMcp {
    pub url: String,
    pub catalog: Arc<CatalogProbe>,
    pub resource_body: Arc<RwLock<String>>,
    pub updates: broadcast::Sender<String>,
    pub create_item_calls: Arc<AtomicUsize>,
}

pub async fn spawn_mcp_server(
    modern: bool,
    required_api_key: Option<String>,
    leak_secret_on_boom: Option<String>,
) -> SpawnedMcp {
    let resource_body = Arc::new(RwLock::new("initial-readme-bytes".to_string()));
    let (updates, _) = broadcast::channel(16);
    let create_item_calls = Arc::new(AtomicUsize::new(0));
    let catalog = Arc::new(CatalogProbe::default());
    let server = E2eMcpServer {
        modern,
        catalog: Arc::clone(&catalog),
        resource_body: Arc::clone(&resource_body),
        updates: updates.clone(),
        create_item_calls: Arc::clone(&create_item_calls),
        subscribed_legacy: Arc::new(AtomicBool::new(false)),
        leak_secret_on_boom,
    };
    let service: StreamableHttpService<E2eMcpServer, LocalSessionManager> =
        StreamableHttpService::new(
            move || Ok(server.clone()),
            Default::default(),
            StreamableHttpServerConfig::default(),
        );
    let mut app = Router::new().nest_service("/mcp", service);
    if let Some(key) = required_api_key {
        app = app.layer(middleware::from_fn(move |req: Request, next: Next| {
            let expected = key.clone();
            async move {
                let got = req.headers().get("x-api-key").and_then(|v| v.to_str().ok());
                if got != Some(expected.as_str()) {
                    return Response::builder()
                        .status(StatusCode::UNAUTHORIZED)
                        .body(axum::body::Body::from("missing api key"))
                        .unwrap();
                }
                next.run(req).await
            }
        }));
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    SpawnedMcp {
        url: format!("http://127.0.0.1:{}/mcp", addr.port()),
        catalog,
        resource_body,
        updates,
        create_item_calls,
    }
}

pub struct SpawnedOAuthMcp {
    pub mcp_url: String,
    pub token_endpoint: String,
    pub refresh_count: Arc<AtomicUsize>,
}

pub async fn spawn_oauth_mcp_server() -> SpawnedOAuthMcp {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://127.0.0.1:{}", addr.port());
    let mcp_url = format!("{base}/mcp");
    let token_endpoint = format!("{base}/token");

    let valid_token = Arc::new(RwLock::new("tok-initial-short".to_string()));
    let expired = Arc::new(AtomicBool::new(false));
    let refresh_count = Arc::new(AtomicUsize::new(0));

    let server = E2eMcpServer {
        modern: true,
        catalog: Arc::default(),
        resource_body: Arc::new(RwLock::new("oauth-readme".into())),
        updates: broadcast::channel(8).0,
        create_item_calls: Arc::new(AtomicUsize::new(0)),
        subscribed_legacy: Arc::new(AtomicBool::new(false)),
        leak_secret_on_boom: None,
    };
    let service: StreamableHttpService<E2eMcpServer, LocalSessionManager> =
        StreamableHttpService::new(
            move || Ok(server.clone()),
            Default::default(),
            StreamableHttpServerConfig::default(),
        );

    let vt_mcp = Arc::clone(&valid_token);
    let exp_mcp = Arc::clone(&expired);
    let mcp_router = Router::new()
        .nest_service("/mcp", service)
        .layer(middleware::from_fn(move |req: Request, next: Next| {
            let vt = Arc::clone(&vt_mcp);
            let exp = Arc::clone(&exp_mcp);
            async move {
                let auth = req
                    .headers()
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let current = vt.read().await.clone();
                if auth != format!("Bearer {current}")
                    || (current == "tok-initial-short" && exp.load(Ordering::SeqCst))
                {
                    return Response::builder()
                        .status(StatusCode::UNAUTHORIZED)
                        .header(header::WWW_AUTHENTICATE, "Bearer error=\"invalid_token\"")
                        .body(axum::body::Body::from("expired or invalid token"))
                        .unwrap();
                }
                next.run(req).await
            }
        }));

    let base_meta = base.clone();
    let vt_tok = Arc::clone(&valid_token);
    let exp_tok = Arc::clone(&expired);
    let rc_tok = Arc::clone(&refresh_count);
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
                        "grant_types_supported": ["client_credentials", "refresh_token"],
                        "response_types_supported": ["code"]
                    }))
                }
            }),
        )
        .route(
            "/token",
            post(move |body: String| {
                let vt = Arc::clone(&vt_tok);
                let exp = Arc::clone(&exp_tok);
                let rc = Arc::clone(&rc_tok);
                async move {
                    if body.contains("grant_type=refresh_token") {
                        let n = rc.fetch_add(1, Ordering::SeqCst) + 1;
                        let new_tok = format!("tok-refreshed-{n}");
                        *vt.write().await = new_tok.clone();
                        exp.store(false, Ordering::SeqCst);
                        return axum::Json(json!({
                            "access_token": new_tok,
                            "token_type": "Bearer",
                            "expires_in": 3600,
                            "refresh_token": format!("refresh-tok-{n}")
                        }))
                        .into_response();
                    }
                    // Initial client_credentials grant: 1s expiry so refresh triggers cleanly
                    *vt.write().await = "tok-initial-short".into();
                    exp.store(false, Ordering::SeqCst);
                    axum::Json(json!({
                        "access_token": "tok-initial-short",
                        "token_type": "Bearer",
                        "expires_in": 1,
                        "refresh_token": "refresh-tok-0"
                    }))
                    .into_response()
                }
            }),
        )
        .merge(mcp_router);

    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    SpawnedOAuthMcp {
        mcp_url,
        token_endpoint,
        refresh_count,
    }
}

pub async fn run_cli(
    home: &Path,
    cwd: Option<&Path>,
    args: &[&str],
    envs: &[(&str, &str)],
    stdin_data: Option<&str>,
) -> Output {
    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_tea-mcp"));
    cmd.args(args)
        .env("TEA_MCP_HOME", home)
        .env_remove("CI")
        .env_remove("TEA_MCP_SESSION")
        .env_remove("TEA_MCP_JSON")
        .env_remove("TEA_MCP_CREDENTIAL_STORE")
        .env_remove("TEA_MCP_STORE_PASSPHRASE")
        .env_remove("TEA_MCP_STORE_KEY_FILE")
        .env_remove("TEA_MCP_FORCE_KEYCHAIN_UNAVAILABLE")
        .env_remove("TEA_MCP_PROXY_BEARER_TOKEN")
        .env_remove("TEA_MCP_CLIENT_SECRET")
        .env_remove("TEA_MCP_BEARER_TOKEN")
        .env("NO_COLOR", "1");
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = cmd.spawn().expect("spawn tea-mcp");
    if let Some(data) = stdin_data {
        use tokio::io::AsyncWriteExt;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(data.as_bytes()).await.unwrap();
            stdin.shutdown().await.ok();
        }
    }
    child.wait_with_output().await.expect("wait tea-mcp")
}

pub async fn cleanup_sessions(home: &Path, envs: &[(&str, &str)]) {
    let _ = run_cli(
        home,
        None,
        &["session", "close", "--all", "--yes"],
        envs,
        None,
    )
    .await;
}

pub async fn force_kill_bridge_and_wait(pid: u32, lock_path: &Path) {
    #[cfg(unix)]
    {
        let status = tokio::process::Command::new("kill")
            .args(["-9", &pid.to_string()])
            .status()
            .await
            .expect("spawn kill");
        assert!(status.success(), "kill -9 {pid} failed: {status}");
    }
    #[cfg(windows)]
    {
        let status = tokio::process::Command::new("taskkill")
            .args(["/F", "/PID", &pid.to_string()])
            .status()
            .await
            .expect("spawn taskkill");
        assert!(status.success(), "taskkill /F /PID {pid} failed: {status}");
    }
    for _ in 0..60 {
        if !tea_mcp::storage::sessions::is_bridge_alive(lock_path) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        !tea_mcp::storage::sessions::is_bridge_alive(lock_path),
        "bridge pid {pid} lock `{}` remained held after kill",
        lock_path.display()
    );
}

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::Response;
use rmcp::handler::server::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CompleteRequestParams, CompleteResult,
    ErrorData as McpError, GetPromptRequestParams, GetPromptResponse, ListPromptsResult,
    ListResourceTemplatesResult, ListResourcesResult, ListToolsResult, PaginatedRequestParams,
    ReadResourceRequestParams, ReadResourceResponse, ResourceUpdatedNotificationParam,
    ServerCapabilities, ServerConfig, SubscribeRequestParams, SubscriptionFilter,
    UnsubscribeRequestParams,
};
use rmcp::service::{RequestContext, RoleServer, SubscriptionContext};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, broadcast, oneshot};

use crate::cli::args::{format_host_port, parse_proxy_bind};
use crate::error::{AppError, RedactedSecret, redact_text};
use crate::mcp::{McpNotification, McpUpstream, register_secret_in_sink};

pub struct ProxyConfig {
    pub bind: String,
    pub bearer_token: Option<RedactedSecret>,
    pub upstream_secrets: Arc<RwLock<Vec<String>>>,
}

pub struct ProxyHandle {
    pub addr: SocketAddr,
    pub shutdown_tx: oneshot::Sender<()>,
}

impl ProxyHandle {
    pub fn shutdown(self) {
        let _ = self.shutdown_tx.send(());
    }
}

#[derive(Clone)]
struct ProxyServerHandler {
    upstream: Arc<dyn McpUpstream>,
    notifications: broadcast::Sender<McpNotification>,
    upstream_secrets: Arc<RwLock<Vec<String>>>,
    legacy_subs: Arc<Mutex<HashMap<String, oneshot::Sender<()>>>>,
}

impl ProxyServerHandler {
    fn secrets_snapshot(&self) -> Vec<String> {
        self.upstream_secrets
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn map_err(&self, err: AppError) -> McpError {
        let secrets = self.secrets_snapshot();
        let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
        let safe = redact_text(&err.message, &refs);
        McpError::internal_error(safe, None)
    }

    fn redact_payload<T: serde::Serialize + serde::de::DeserializeOwned>(
        &self,
        item: T,
    ) -> Result<T, McpError> {
        let secrets = self.secrets_snapshot();
        let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
        let mut val = serde_json::to_value(&item).map_err(|_| {
            McpError::internal_error("Failed to serialize upstream payload for redaction", None)
        })?;
        redact_json_value(&mut val, &refs);
        serde_json::from_value(val)
            .map_err(|_| McpError::internal_error("Failed to redact upstream payload safely", None))
    }
}

fn redact_json_value(val: &mut Value, secrets: &[&str]) {
    match val {
        Value::String(s) => {
            *s = redact_text(s, secrets);
        }
        Value::Array(arr) => {
            for elem in arr {
                redact_json_value(elem, secrets);
            }
        }
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                // Preserve MCP protocol enum discriminators (e.g., "type": "text", "role": "user")
                // so a colliding header/env value cannot break deserialization.
                if matches!(k.as_str(), "type" | "role") && v.is_string() {
                    continue;
                }
                redact_json_value(v, secrets);
            }
        }
        _ => {}
    }
}

impl ServerHandler for ProxyServerHandler {
    #[allow(deprecated)]
    fn get_info(&self) -> ServerConfig {
        let caps = ServerCapabilities::builder()
            .enable_tools()
            .enable_resources()
            .enable_resources_subscribe()
            .enable_prompts()
            .enable_completions()
            .enable_logging()
            .build();
        ServerConfig::new(caps)
    }

    async fn ping(&self, _context: RequestContext<RoleServer>) -> Result<(), McpError> {
        self.upstream
            .ping()
            .await
            .map(|_| ())
            .map_err(|e| self.map_err(e))
    }

    #[allow(deprecated)]
    async fn set_level(
        &self,
        request: rmcp::model::SetLevelRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<(), McpError> {
        let level = format!("{:?}", request.level).to_lowercase();
        self.upstream
            .set_log_level(&level)
            .await
            .map_err(|e| self.map_err(e))
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let tools = self
            .upstream
            .list_tools()
            .await
            .map_err(|e| self.map_err(e))?;
        self.redact_payload(ListToolsResult::with_all_items(tools))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let res = self
            .upstream
            .call_tool(&request.name, request.arguments)
            .await
            .map_err(|e| self.map_err(e))?;
        Ok(self.redact_payload(res)?.into())
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        let list = self
            .upstream
            .list_resources()
            .await
            .map_err(|e| self.map_err(e))?;
        self.redact_payload(ListResourcesResult::with_all_items(list))
    }

    async fn list_resource_templates(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourceTemplatesResult, McpError> {
        let list = self
            .upstream
            .list_resource_templates()
            .await
            .map_err(|e| self.map_err(e))?;
        self.redact_payload(ListResourceTemplatesResult::with_all_items(list))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        let res = self
            .upstream
            .read_resource(&request.uri)
            .await
            .map_err(|e| self.map_err(e))?;
        Ok(self.redact_payload(res)?.into())
    }

    async fn list_prompts(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListPromptsResult, McpError> {
        let list = self
            .upstream
            .list_prompts()
            .await
            .map_err(|e| self.map_err(e))?;
        self.redact_payload(ListPromptsResult::with_all_items(list))
    }

    async fn get_prompt(
        &self,
        request: GetPromptRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<GetPromptResponse, McpError> {
        let res = self
            .upstream
            .get_prompt(&request.name, request.arguments)
            .await
            .map_err(|e| self.map_err(e))?;
        Ok(self.redact_payload(res)?.into())
    }

    async fn complete(
        &self,
        request: CompleteRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CompleteResult, McpError> {
        let res = self
            .upstream
            .complete(request)
            .await
            .map_err(|e| self.map_err(e))?;
        self.redact_payload(res)
    }

    fn accepted_subscription_filter(
        &self,
        requested: &SubscriptionFilter,
    ) -> Option<SubscriptionFilter> {
        Some(requested.clone())
    }

    async fn listen(&self, subscription: SubscriptionContext) -> Result<(), McpError> {
        if let Some(uris) = &subscription.accepted().resource_subscriptions {
            for uri in uris {
                let _ = self.upstream.subscribe_resource(uri).await;
            }
        }
        let mut rx = self.notifications.subscribe();
        loop {
            tokio::select! {
                _ = subscription.cancelled() => break,
                item = rx.recv() => {
                    match item {
                        Ok(McpNotification::ResourceUpdated { uri }) => {
                            let _ = subscription.sink().notify_resource_updated(uri).await;
                        }
                        Ok(McpNotification::ToolsListChanged) => {
                            let _ = subscription.sink().notify_tool_list_changed().await;
                        }
                        Ok(McpNotification::ResourcesListChanged) => {
                            let _ = subscription.sink().notify_resource_list_changed().await;
                        }
                        Ok(McpNotification::PromptsListChanged) => {
                            let _ = subscription.sink().notify_prompt_list_changed().await;
                        }
                        Ok(McpNotification::LogMessage { .. })
                        | Err(broadcast::error::RecvError::Lagged(_)) => {}
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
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
        self.upstream
            .subscribe_resource(&request.uri)
            .await
            .map_err(|e| self.map_err(e))?;
        let mut rx = self.notifications.subscribe();
        let peer = context.peer.clone();
        let target_uri = request.uri.clone();
        let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();
        if let Some(prev) = self.legacy_subs.lock().await.insert(request.uri, cancel_tx) {
            let _ = prev.send(());
        }
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut cancel_rx => break,
                    item = rx.recv() => {
                        match item {
                            Ok(McpNotification::ResourceUpdated { uri }) if uri == target_uri => {
                                if peer
                                    .notify_resource_updated(ResourceUpdatedNotificationParam::new(uri))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
        });
        Ok(())
    }

    async fn unsubscribe(
        &self,
        request: UnsubscribeRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<(), McpError> {
        // Stop this proxy's legacy forwarding task without cancelling host Bridge subscriptions.
        if let Some(tx) = self.legacy_subs.lock().await.remove(&request.uri) {
            let _ = tx.send(());
        }
        Ok(())
    }
}

fn verify_bearer_constant_time(header_val: Option<&str>, expected_digest: &[u8; 32]) -> bool {
    let Some(raw) = header_val else {
        return false;
    };
    let Some(token) = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
    else {
        return false;
    };
    let got_digest = Sha256::digest(token.trim().as_bytes());
    got_digest.as_slice().ct_eq(expected_digest).into()
}

fn validate_proxy_token(
    bind: &str,
    is_loopback: bool,
    bearer_token: Option<RedactedSecret>,
) -> Result<Option<RedactedSecret>, AppError> {
    let validated = match bearer_token {
        Some(t) if t.expose().trim().is_empty() => {
            return Err(AppError::auth(
                "Proxy bearer token cannot be empty or whitespace-only.",
                Some("Provide a non-empty token via `--proxy-bearer-token-stdin` or `TEA_MCP_PROXY_BEARER_TOKEN`.".into()),
            ));
        }
        other => other,
    };
    if !is_loopback && validated.is_none() {
        return Err(AppError::auth(
            format!("Refusing to bind `--proxy {bind}` on non-loopback interface without bearer token."),
            Some("Provide `--proxy-bearer-token-stdin` or `TEA_MCP_PROXY_BEARER_TOKEN`, or bind to `127.0.0.1`.".into()),
        ));
    }
    Ok(validated)
}

fn expand_proxy_secret_variants(secrets: &RwLock<Vec<String>>) {
    let initial = secrets.read().map(|g| g.clone()).unwrap_or_default();
    for s in &initial {
        register_secret_in_sink(secrets, s);
    }
}

fn build_proxy_router(
    service: StreamableHttpService<ProxyServerHandler, LocalSessionManager>,
    validated_token: Option<RedactedSecret>,
) -> Router {
    let app = Router::new().nest_service("/mcp", service);
    let Some(token) = validated_token else {
        return app;
    };
    let expected_digest: [u8; 32] = Sha256::digest(token.expose().trim().as_bytes()).into();
    app.layer(middleware::from_fn(
        move |req: Request, next: Next| async move {
            let auth_hdr = req
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok());
            if !verify_bearer_constant_time(auth_hdr, &expected_digest) {
                return Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .header(header::WWW_AUTHENTICATE, "Bearer")
                    .body(Body::from("Unauthorized"))
                    .unwrap();
            }
            next.run(req).await
        },
    ))
}

pub async fn start_proxy_server(
    config: ProxyConfig,
    upstream: Arc<dyn McpUpstream>,
    notifications: broadcast::Sender<McpNotification>,
) -> Result<ProxyHandle, AppError> {
    let spec = parse_proxy_bind(&config.bind)?;
    let validated_token =
        validate_proxy_token(&config.bind, spec.is_loopback, config.bearer_token)?;
    expand_proxy_secret_variants(&config.upstream_secrets);

    let mut http_cfg = StreamableHttpServerConfig::default();
    if spec.is_wildcard {
        http_cfg.allowed_hosts.clear();
    } else if !spec.is_loopback && !http_cfg.allowed_hosts.contains(&spec.host) {
        http_cfg.allowed_hosts.push(spec.host.clone());
    }
    let cancel_token = http_cfg.cancellation_token.clone();

    let upstream_secrets = config.upstream_secrets;
    let service: StreamableHttpService<ProxyServerHandler, LocalSessionManager> =
        StreamableHttpService::new(
            move || {
                Ok(ProxyServerHandler {
                    upstream: Arc::clone(&upstream),
                    notifications: notifications.clone(),
                    upstream_secrets: Arc::clone(&upstream_secrets),
                    legacy_subs: Arc::new(Mutex::new(HashMap::new())),
                })
            },
            Default::default(),
            http_cfg,
        );
    let app = build_proxy_router(service, validated_token);

    let bind_addr = format_host_port(&spec.host, spec.port);
    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .map_err(|e| {
            AppError::network(
                "proxy_bind",
                format!("Failed to bind local proxy `{bind_addr}`: {e}"),
                false,
                Some("Choose another port with `--proxy <port>`.".into()),
            )
        })?;
    let bound = listener
        .local_addr()
        .map_err(|e| AppError::server(format!("Failed to resolve proxy addr: {e}"), None))?;

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
                cancel_token.cancel();
            })
            .await;
    });

    Ok(ProxyHandle {
        addr: bound,
        shutdown_tx,
    })
}

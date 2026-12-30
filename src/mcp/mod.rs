mod connect;
mod exec_client;
pub mod schema;

pub(crate) use connect::connect_rmcp_with_handshake_timeout;
pub use connect::{
    connect_rmcp, push_env_secret_variants, push_header_secret_variants, push_secret_variants,
    register_secret_in_sink,
};

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use rmcp::handler::client::ClientHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResult, ClientConfig, ClientRequest, CompleteRequestParams,
    CompleteResult, DEFAULT_LIST_ALL_MAX_PAGES, GetPromptRequestParams, GetPromptResult,
    Implementation, PaginatedRequestParams, PingRequest, Prompt, ProtocolVersion,
    ReadResourceRequestParams, ReadResourceResult, RequestMetaObject, Resource, ResourceTemplate,
    ResourceUpdatedNotificationParam, SubscribeRequestParams, SubscriptionFilter, Tool,
    UnsubscribeRequestParams,
};
use rmcp::service::{NotificationContext, Peer, RoleClient, RunningService, ServiceError};
use rmcp::transport::auth::AuthorizationManager;
use serde_json::{Map, Value};
use tokio::sync::{Mutex, mpsc, oneshot};

use crate::error::{AppError, RedactedSecret, redact_text};
use connect::{map_error_string, parse_logging_level, timeout_err};

#[derive(Debug, Clone)]
pub enum McpNotification {
    ResourceUpdated {
        uri: String,
    },
    LogMessage {
        level: String,
        logger: Option<String>,
        data: Value,
    },
    ToolsListChanged,
    ResourcesListChanged,
    PromptsListChanged,
}

#[derive(Debug, Clone)]
pub enum McpTransportTarget {
    Http {
        url: String,
        headers: HashMap<String, RedactedSecret>,
    },
    Stdio {
        command: String,
        args: Vec<String>,
        cwd: Option<String>,
        env: HashMap<String, RedactedSecret>,
    },
}

pub struct McpConnectOptions {
    pub target: McpTransportTarget,
    pub timeout: Duration,
    pub insecure: bool,
    pub auth_manager: Option<AuthorizationManager>,
    pub exec_auth: Option<Arc<crate::auth::ExecCredentialRuntime>>,
    pub profile_hint: Option<String>,
    pub shared_secrets: Option<Arc<std::sync::RwLock<Vec<String>>>>,
}

pub struct McpConnectOutcome {
    pub client: Arc<dyn McpUpstream>,
    pub warnings: Vec<String>,
}

#[async_trait]
pub trait McpUpstream: Send + Sync {
    fn protocol_version(&self) -> String;
    fn is_modern(&self) -> bool;
    fn server_info(&self) -> Value;
    fn server_capabilities(&self) -> Value {
        self.server_info()
            .get("capabilities")
            .cloned()
            .unwrap_or(Value::Null)
    }
    fn server_instructions(&self) -> Option<String> {
        self.server_info()
            .get("instructions")
            .and_then(Value::as_str)
            .map(ToString::to_string)
    }
    async fn ping(&self) -> Result<u64, AppError>;
    async fn set_log_level(&self, level: &str) -> Result<(), AppError>;
    async fn list_tools(&self) -> Result<Vec<Tool>, AppError>;
    /// Return the first exact match in catalog order.
    async fn get_tool(&self, name: &str) -> Result<Option<Tool>, AppError> {
        Ok(self
            .list_tools()
            .await?
            .into_iter()
            .find(|tool| tool.name == name))
    }
    async fn call_tool(
        &self,
        name: &str,
        arguments: Option<Map<String, Value>>,
    ) -> Result<CallToolResult, AppError>;
    async fn list_resources(&self) -> Result<Vec<Resource>, AppError>;
    async fn list_resource_templates(&self) -> Result<Vec<ResourceTemplate>, AppError>;
    async fn read_resource(&self, uri: &str) -> Result<ReadResourceResult, AppError>;
    async fn subscribe_resource(&self, uri: &str) -> Result<(), AppError>;
    async fn unsubscribe_resource(&self, uri: &str) -> Result<(), AppError>;
    async fn list_prompts(&self) -> Result<Vec<Prompt>, AppError>;
    async fn get_prompt(
        &self,
        name: &str,
        arguments: Option<Map<String, Value>>,
    ) -> Result<GetPromptResult, AppError>;
    async fn complete(&self, params: CompleteRequestParams) -> Result<CompleteResult, AppError>;
    async fn close(&self) -> Result<(), AppError>;
}

#[derive(Clone)]
pub(crate) struct TeaClientHandler {
    pub(crate) notify_tx: mpsc::Sender<McpNotification>,
    pub(crate) preferred_legacy: Option<ProtocolVersion>,
}

impl ClientHandler for TeaClientHandler {
    fn get_info(&self) -> ClientConfig {
        let mut cfg = ClientConfig::default();
        cfg.client_info = Implementation::new("tea-mcp", env!("CARGO_PKG_VERSION"));
        if let Some(v) = &self.preferred_legacy {
            cfg.protocol_version = v.clone();
        }
        cfg
    }

    async fn on_resource_updated(
        &self,
        params: ResourceUpdatedNotificationParam,
        _context: NotificationContext<RoleClient>,
    ) {
        let _ = self
            .notify_tx
            .try_send(McpNotification::ResourceUpdated { uri: params.uri });
    }

    #[allow(deprecated)]
    async fn on_logging_message(
        &self,
        params: rmcp::model::LoggingMessageNotificationParam,
        _context: NotificationContext<RoleClient>,
    ) {
        let _ = self.notify_tx.try_send(McpNotification::LogMessage {
            level: format!("{:?}", params.level).to_lowercase(),
            logger: params.logger,
            data: params.data,
        });
    }

    async fn on_tool_list_changed(&self, _context: NotificationContext<RoleClient>) {
        let _ = self.notify_tx.try_send(McpNotification::ToolsListChanged);
    }

    async fn on_resource_list_changed(&self, _context: NotificationContext<RoleClient>) {
        let _ = self
            .notify_tx
            .try_send(McpNotification::ResourcesListChanged);
    }

    async fn on_prompt_list_changed(&self, _context: NotificationContext<RoleClient>) {
        let _ = self.notify_tx.try_send(McpNotification::PromptsListChanged);
    }
}

pub struct RmcpClient {
    pub(crate) running: Mutex<Option<RunningService<RoleClient, TeaClientHandler>>>,
    pub(crate) peer: Peer<RoleClient>,
    pub(crate) protocol_version: ProtocolVersion,
    pub(crate) server_info_json: Value,
    pub(crate) notify_tx: mpsc::Sender<McpNotification>,
    pub(crate) active_subscriptions: Mutex<HashMap<String, oneshot::Sender<()>>>,
    pub(crate) profile_hint: Option<String>,
    pub(crate) known_secrets: Arc<std::sync::RwLock<Vec<String>>>,
    pub(crate) timeout: Duration,
}

impl RmcpClient {
    fn map_service_err(&self, err: ServiceError, non_idempotent: bool) -> AppError {
        let snapshot = self
            .known_secrets
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        if let ServiceError::McpError(data) = err {
            let secret_refs: Vec<&str> = snapshot.iter().map(String::as_str).collect();
            let safe = redact_text(&format!("{data}"), &secret_refs);
            return AppError::server(format!("MCP server error: {safe}"), None);
        }
        map_error_string(
            &format!("{err}"),
            &snapshot,
            self.profile_hint.as_deref(),
            non_idempotent,
        )
    }
}

#[async_trait]
impl McpUpstream for RmcpClient {
    fn protocol_version(&self) -> String {
        self.protocol_version.to_string()
    }

    fn is_modern(&self) -> bool {
        self.protocol_version >= ProtocolVersion::V_2026_07_28
    }

    fn server_info(&self) -> Value {
        self.server_info_json.clone()
    }

    async fn ping(&self) -> Result<u64, AppError> {
        let start = Instant::now();
        if self.is_modern() {
            tokio::time::timeout(self.timeout, self.peer.discover(RequestMetaObject::new()))
                .await
                .map_err(|_| timeout_err("ping", false))?
                .map_err(|e| self.map_service_err(e, false))?;
        } else {
            let req = ClientRequest::PingRequest(PingRequest::default());
            tokio::time::timeout(self.timeout, self.peer.send_request(req))
                .await
                .map_err(|_| timeout_err("ping", false))?
                .map_err(|e| self.map_service_err(e, false))?;
        }
        Ok(start.elapsed().as_millis() as u64)
    }

    async fn set_log_level(&self, level: &str) -> Result<(), AppError> {
        if self.is_modern() {
            return Err(AppError::server(
                format!(
                    "Server protocol `{}` does not support `logging/setLevel` (removed in SEP-2577).",
                    self.protocol_version
                ),
                Some("Use `tea-mcp session logs` to inspect bridge and server logs.".into()),
            ));
        }
        #[allow(deprecated)]
        let parsed = parse_logging_level(level)?;
        #[allow(deprecated)]
        {
            let params = rmcp::model::SetLevelRequestParams::new(parsed);
            tokio::time::timeout(self.timeout, self.peer.set_level(params))
                .await
                .map_err(|_| timeout_err("set_log_level", false))?
                .map_err(|e| self.map_service_err(e, false))
        }
    }

    async fn list_tools(&self) -> Result<Vec<Tool>, AppError> {
        tokio::time::timeout(self.timeout, self.peer.list_all_tools())
            .await
            .map_err(|_| timeout_err("tools/list", false))?
            .map_err(|e| self.map_service_err(e, false))
    }

    async fn get_tool(&self, name: &str) -> Result<Option<Tool>, AppError> {
        let lookup = async {
            let mut cursor = None;
            for _ in 0..DEFAULT_LIST_ALL_MAX_PAGES {
                let params = PaginatedRequestParams::default().with_cursor(cursor);
                let page = self.peer.list_tools(Some(params)).await?;
                if let Some(tool) = page.tools.into_iter().find(|tool| tool.name == name) {
                    return Ok(Some(tool));
                }
                // Cursors are opaque; even an empty string denotes another page.
                cursor = page.next_cursor;
                if cursor.is_none() {
                    return Ok(None);
                }
            }
            Err(ServiceError::ListPaginationExceeded {
                max_pages: DEFAULT_LIST_ALL_MAX_PAGES,
            })
        };
        tokio::time::timeout(self.timeout, lookup)
            .await
            .map_err(|_| timeout_err("tools/list", false))?
            .map_err(|e| self.map_service_err(e, false))
    }

    async fn call_tool(
        &self,
        name: &str,
        arguments: Option<Map<String, Value>>,
    ) -> Result<CallToolResult, AppError> {
        let mut params = CallToolRequestParams::new(name.to_string());
        if let Some(args) = arguments {
            params = params.with_arguments(args);
        }
        tokio::time::timeout(self.timeout, self.peer.call_tool(params))
            .await
            .map_err(|_| timeout_err("tools/call", true))?
            .map_err(|e| self.map_service_err(e, true))
    }

    async fn list_resources(&self) -> Result<Vec<Resource>, AppError> {
        tokio::time::timeout(self.timeout, self.peer.list_all_resources())
            .await
            .map_err(|_| timeout_err("resources/list", false))?
            .map_err(|e| self.map_service_err(e, false))
    }

    async fn list_resource_templates(&self) -> Result<Vec<ResourceTemplate>, AppError> {
        tokio::time::timeout(self.timeout, self.peer.list_all_resource_templates())
            .await
            .map_err(|_| timeout_err("resources/templates/list", false))?
            .map_err(|e| self.map_service_err(e, false))
    }

    async fn read_resource(&self, uri: &str) -> Result<ReadResourceResult, AppError> {
        let params = ReadResourceRequestParams::new(uri.to_string());
        tokio::time::timeout(self.timeout, self.peer.read_resource(params))
            .await
            .map_err(|_| timeout_err("resources/read", false))?
            .map_err(|e| self.map_service_err(e, false))
    }

    async fn subscribe_resource(&self, uri: &str) -> Result<(), AppError> {
        if self.is_modern() {
            let mut filter = SubscriptionFilter::new();
            filter.resource_subscriptions = Some(vec![uri.to_string()]);
            let mut sub = tokio::time::timeout(self.timeout, self.peer.listen(filter))
                .await
                .map_err(|_| timeout_err("subscriptions/listen", false))?
                .map_err(|e| self.map_service_err(e, false))?;
            let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();
            let notify_tx = self.notify_tx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = &mut cancel_rx => {
                            let _ = sub.cancel().await;
                            break;
                        }
                        item = sub.next() => {
                            match item {
                                Ok(Some(rmcp::model::ServerNotification::ResourceUpdatedNotification(n))) => {
                                    let _ = notify_tx.try_send(McpNotification::ResourceUpdated {
                                        uri: n.params.uri,
                                    });
                                }
                                Ok(Some(rmcp::model::ServerNotification::ToolListChangedNotification(_))) => {
                                    let _ = notify_tx.try_send(McpNotification::ToolsListChanged);
                                }
                                Ok(Some(rmcp::model::ServerNotification::ResourceListChangedNotification(_))) => {
                                    let _ = notify_tx.try_send(McpNotification::ResourcesListChanged);
                                }
                                Ok(Some(rmcp::model::ServerNotification::PromptListChangedNotification(_))) => {
                                    let _ = notify_tx.try_send(McpNotification::PromptsListChanged);
                                }
                                Ok(Some(_)) => {}
                                Ok(None) | Err(_) => break,
                            }
                        }
                    }
                }
            });
            let mut subs = self.active_subscriptions.lock().await;
            if let Some(prev) = subs.insert(uri.to_string(), cancel_tx) {
                let _ = prev.send(());
            }
            Ok(())
        } else {
            let params = SubscribeRequestParams::new(uri.to_string());
            #[allow(deprecated)]
            let fut = self.peer.subscribe(params);
            tokio::time::timeout(self.timeout, fut)
                .await
                .map_err(|_| timeout_err("resources/subscribe", false))?
                .map_err(|e| self.map_service_err(e, false))
        }
    }

    async fn unsubscribe_resource(&self, uri: &str) -> Result<(), AppError> {
        if self.is_modern() {
            let mut subs = self.active_subscriptions.lock().await;
            if let Some(tx) = subs.remove(uri) {
                let _ = tx.send(());
            }
            Ok(())
        } else {
            let params = UnsubscribeRequestParams::new(uri.to_string());
            #[allow(deprecated)]
            let fut = self.peer.unsubscribe(params);
            tokio::time::timeout(self.timeout, fut)
                .await
                .map_err(|_| timeout_err("resources/unsubscribe", false))?
                .map_err(|e| self.map_service_err(e, false))
        }
    }

    async fn list_prompts(&self) -> Result<Vec<Prompt>, AppError> {
        tokio::time::timeout(self.timeout, self.peer.list_all_prompts())
            .await
            .map_err(|_| timeout_err("prompts/list", false))?
            .map_err(|e| self.map_service_err(e, false))
    }

    async fn get_prompt(
        &self,
        name: &str,
        arguments: Option<Map<String, Value>>,
    ) -> Result<GetPromptResult, AppError> {
        let mut params = GetPromptRequestParams::new(name.to_string());
        if let Some(args) = arguments {
            params = params.with_arguments(args);
        }
        tokio::time::timeout(self.timeout, self.peer.get_prompt(params))
            .await
            .map_err(|_| timeout_err("prompts/get", false))?
            .map_err(|e| self.map_service_err(e, false))
    }

    async fn complete(&self, params: CompleteRequestParams) -> Result<CompleteResult, AppError> {
        tokio::time::timeout(self.timeout, self.peer.complete(params))
            .await
            .map_err(|_| timeout_err("completion/complete", false))?
            .map_err(|e| self.map_service_err(e, false))
    }

    async fn close(&self) -> Result<(), AppError> {
        let mut subs = self.active_subscriptions.lock().await;
        for (_, tx) in subs.drain() {
            let _ = tx.send(());
        }
        drop(subs);
        let mut guard = self.running.lock().await;
        if let Some(service) = guard.take() {
            let _ = service.cancel().await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;

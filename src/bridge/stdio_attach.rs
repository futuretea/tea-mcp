use std::time::Duration;

use rmcp::handler::server::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, CompleteRequestParams, CompleteResult,
    ErrorData as McpError, GetPromptRequestParams, GetPromptResponse, GetPromptResult,
    Implementation, ListPromptsResult, ListResourceTemplatesResult, ListResourcesResult,
    ListToolsResult, PaginatedRequestParams, Prompt, ReadResourceRequestParams,
    ReadResourceResponse, ReadResourceResult, Resource, ResourceTemplate,
    ResourceUpdatedNotificationParam, ServerCapabilities, ServerConfig, SubscribeRequestParams,
    Tool, UnsubscribeRequestParams,
};
use rmcp::service::{Peer, RequestContext, RoleServer, ServiceExt};
use serde::de::DeserializeOwned;
use tokio::io::AsyncBufReadExt;

use crate::cli::args::CredentialStoreChoice;
use crate::error::AppError;
use crate::paths::AppPaths;

use super::client::{send_session_request, subscribe_session_events};
use super::protocol::{BridgeEvent, IpcMethod};

#[derive(Clone)]
struct BridgeAttachServerHandler {
    paths: AppPaths,
    session_name: String,
    timeout: Duration,
    store_choice: CredentialStoreChoice,
    server_info: Option<Implementation>,
    instructions: Option<String>,
    has_resources: bool,
    has_prompts: bool,
}

impl BridgeAttachServerHandler {
    async fn call_ipc<T: DeserializeOwned>(
        &self,
        idempotent: bool,
        method: IpcMethod,
        label: &str,
    ) -> Result<T, McpError> {
        let res = send_session_request(
            &self.paths,
            &self.session_name,
            idempotent,
            method,
            self.timeout,
            Some(&self.store_choice),
        )
        .await
        .map_err(|e| McpError::internal_error(e.message, None))?;
        serde_json::from_value(res.data).map_err(|e| {
            McpError::internal_error(format!("Failed to decode bridge {label}: {e}"), None)
        })
    }
}

impl ServerHandler for BridgeAttachServerHandler {
    #[allow(deprecated)]
    fn get_info(&self) -> ServerConfig {
        let caps = match (self.has_resources, self.has_prompts) {
            (true, true) => ServerCapabilities::builder()
                .enable_tools()
                .enable_resources()
                .enable_prompts()
                .enable_completions()
                .enable_logging()
                .build(),
            (true, false) => ServerCapabilities::builder()
                .enable_tools()
                .enable_resources()
                .enable_completions()
                .enable_logging()
                .build(),
            (false, true) => ServerCapabilities::builder()
                .enable_tools()
                .enable_prompts()
                .enable_completions()
                .enable_logging()
                .build(),
            (false, false) => ServerCapabilities::builder()
                .enable_tools()
                .enable_logging()
                .build(),
        };
        let mut cfg = ServerConfig::new(caps);
        if let Some(info) = &self.server_info {
            cfg.server_info = info.clone();
        }
        if let Some(instr) = &self.instructions {
            cfg.instructions = Some(instr.clone());
        }
        cfg
    }

    async fn ping(&self, _context: RequestContext<RoleServer>) -> Result<(), McpError> {
        let _val: serde_json::Value = self.call_ipc(true, IpcMethod::Ping, "ping").await?;
        Ok(())
    }

    #[allow(deprecated)]
    async fn set_level(
        &self,
        request: rmcp::model::SetLevelRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<(), McpError> {
        let level = format!("{:?}", request.level).to_lowercase();
        let _val: serde_json::Value = self
            .call_ipc(true, IpcMethod::SetLogLevel { level }, "set_log_level")
            .await?;
        Ok(())
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let tools: Vec<Tool> = self.call_ipc(true, IpcMethod::ListTools, "tools").await?;
        Ok(ListToolsResult::with_all_items(tools))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        // Non-idempotent calls MUST NEVER replay (`idempotent = false`).
        let res: CallToolResult = self
            .call_ipc(
                false,
                IpcMethod::CallTool {
                    name: request.name.into_owned(),
                    arguments: request.arguments,
                },
                "tool result",
            )
            .await?;
        Ok(res.into())
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        let list: Vec<Resource> = self
            .call_ipc(true, IpcMethod::ListResources, "resources")
            .await?;
        Ok(ListResourcesResult::with_all_items(list))
    }

    async fn list_resource_templates(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourceTemplatesResult, McpError> {
        let list: Vec<ResourceTemplate> = self
            .call_ipc(true, IpcMethod::ListResourceTemplates, "resource templates")
            .await?;
        Ok(ListResourceTemplatesResult::with_all_items(list))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        let res: ReadResourceResult = self
            .call_ipc(
                true,
                IpcMethod::ReadResource { uri: request.uri },
                "resource",
            )
            .await?;
        Ok(res.into())
    }

    async fn list_prompts(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListPromptsResult, McpError> {
        let list: Vec<Prompt> = self
            .call_ipc(true, IpcMethod::ListPrompts, "prompts")
            .await?;
        Ok(ListPromptsResult::with_all_items(list))
    }

    async fn get_prompt(
        &self,
        request: GetPromptRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<GetPromptResponse, McpError> {
        let res: GetPromptResult = self
            .call_ipc(
                true,
                IpcMethod::GetPrompt {
                    name: request.name,
                    arguments: request.arguments,
                },
                "prompt",
            )
            .await?;
        Ok(res.into())
    }

    async fn complete(
        &self,
        request: CompleteRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CompleteResult, McpError> {
        self.call_ipc(true, IpcMethod::Complete { params: request }, "completion")
            .await
    }

    async fn subscribe(
        &self,
        _request: SubscribeRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<(), McpError> {
        Ok(())
    }

    async fn unsubscribe(
        &self,
        _request: UnsubscribeRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<(), McpError> {
        Ok(())
    }
}

fn spawn_event_forwarder(
    paths: AppPaths,
    session_name: String,
    timeout: Duration,
    peer: Peer<RoleServer>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Ok(mut reader) = subscribe_session_events(&paths, &session_name, timeout).await else {
            return;
        };
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    let Ok(evt) = serde_json::from_str::<BridgeEvent>(line.trim()) else {
                        continue;
                    };
                    let send_res = match evt {
                        BridgeEvent::ToolsListChanged => peer.notify_tool_list_changed().await,
                        BridgeEvent::ResourcesListChanged => {
                            peer.notify_resource_list_changed().await
                        }
                        BridgeEvent::PromptsListChanged => peer.notify_prompt_list_changed().await,
                        BridgeEvent::ResourceUpdated { uri } => {
                            peer.notify_resource_updated(ResourceUpdatedNotificationParam::new(uri))
                                .await
                        }
                    };
                    if send_res.is_err() {
                        break;
                    }
                }
            }
        }
    })
}

/// Attach to an existing live Bridge over owner-only local IPC and expose it as a
/// standard MCP stdio JSON-RPC 2.0 server until stdin hits EOF (leaving the Bridge running).
pub async fn run_stdio_attach(
    paths: AppPaths,
    session_name: String,
    timeout: Duration,
    store_choice: CredentialStoreChoice,
) -> Result<(), AppError> {
    let meta = send_session_request(
        &paths,
        &session_name,
        true,
        IpcMethod::ServerMetadata,
        timeout,
        Some(&store_choice),
    )
    .await?
    .data;

    let server_info = meta
        .get("serverInfo")
        .and_then(|v| v.get("serverInfo").or(Some(v)))
        .and_then(|v| serde_json::from_value::<Implementation>(v.clone()).ok());
    let instructions = meta
        .get("instructions")
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let has_resources = meta
        .get("hasResources")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let has_prompts = meta
        .get("capabilities")
        .and_then(|v| v.get("prompts"))
        .is_some_and(|v| !v.is_null());

    let handler = BridgeAttachServerHandler {
        paths: paths.clone(),
        session_name: session_name.clone(),
        timeout,
        store_choice,
        server_info,
        instructions,
        has_resources,
        has_prompts,
    };

    let service = handler.serve(rmcp::transport::stdio()).await.map_err(|e| {
        AppError::server(
            format!("Failed to start stdio MCP attach server: {e}"),
            None,
        )
    })?;
    let peer = service.peer().clone();
    let event_task = spawn_event_forwarder(paths, session_name, timeout, peer);
    let _ = service.waiting().await;
    event_task.abort();
    Ok(())
}

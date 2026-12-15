use std::path::Path;
use std::sync::Arc;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::error::AppError;
use crate::mcp::McpUpstream;
use crate::storage::atomic_write_bytes;
use crate::storage::sessions::ResourceSubscriptionRecord;

use super::daemon::BridgeState;
use super::protocol::{
    IpcError, IpcMethod, IpcRequest, IpcResponse, append_redacted_log, extract_resource_bytes,
};

pub(crate) async fn sync_resource_to_file(
    upstream: &Arc<dyn McpUpstream>,
    uri: &str,
    abs_path: &Path,
    log_path: &Path,
    secrets: &[String],
) {
    match upstream.read_resource(uri).await {
        Ok(res) => {
            let bytes = extract_resource_bytes(&res);
            if let Err(err) = atomic_write_bytes(abs_path, &bytes, false) {
                append_redacted_log(
                    log_path,
                    "error",
                    &format!(
                        "Failed to write subscribed resource `{uri}` to `{}`: {}",
                        abs_path.display(),
                        err.message
                    ),
                    secrets,
                );
            }
        }
        Err(err) => {
            append_redacted_log(
                log_path,
                "error",
                &format!(
                    "Failed to read subscribed resource `{uri}`: {}",
                    err.message
                ),
                secrets,
            );
        }
    }
}

pub(crate) async fn handle_ipc_connection(
    stream: interprocess::local_socket::tokio::Stream,
    state: BridgeState,
) {
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    if reader.read_line(&mut line).await.is_err() || line.trim().is_empty() {
        return;
    }
    let req: IpcRequest = match serde_json::from_str(line.trim()) {
        Ok(r) => r,
        Err(e) => {
            let resp = IpcResponse {
                id: String::new(),
                ok: false,
                data: None,
                error: Some(IpcError {
                    code: 1,
                    category: "ipc".into(),
                    message: format!("Malformed IPC request: {e}"),
                    retryable: false,
                    hint: None,
                }),
            };
            if let Ok(mut out) = serde_json::to_string(&resp) {
                out.push('\n');
                let _ = write_half.write_all(out.as_bytes()).await;
            }
            return;
        }
    };

    let resp = match dispatch_ipc(&state, req.payload).await {
        Ok(data) => IpcResponse {
            id: req.id,
            ok: true,
            data: Some(data),
            error: None,
        },
        Err(err) => IpcResponse {
            id: req.id,
            ok: false,
            data: None,
            error: Some(IpcError::from(&err)),
        },
    };
    if let Ok(mut out) = serde_json::to_string(&resp) {
        out.push('\n');
        let _ = write_half.write_all(out.as_bytes()).await;
        let _ = write_half.flush().await;
    }
}

async fn dispatch_ipc(state: &BridgeState, method: IpcMethod) -> Result<Value, AppError> {
    match method {
        IpcMethod::Status => Ok(json!({
            "session": state.frame.session_name,
            "instanceId": state.frame.instance_id,
            "protocolVersion": state.upstream.protocol_version(),
            "serverInfo": state.upstream.server_info(),
            "proxyBind": state.frame.proxy_bind,
        })),
        IpcMethod::Ping => {
            let rtt_ms = state.upstream.ping().await?;
            Ok(json!({
                "session": state.frame.session_name,
                "protocolVersion": state.upstream.protocol_version(),
                "rttMs": rtt_ms,
            }))
        }
        IpcMethod::SetLogLevel { level } => {
            state.upstream.set_log_level(&level).await?;
            Ok(json!({ "level": level }))
        }
        IpcMethod::ListTools => {
            let tools = state.upstream.list_tools().await?;
            serde_json::to_value(tools)
                .map_err(|e| AppError::server(format!("Serialize tools failed: {e}"), None))
        }
        IpcMethod::CallTool { name, arguments } => {
            let res = state.upstream.call_tool(&name, arguments).await?;
            serde_json::to_value(res)
                .map_err(|e| AppError::server(format!("Serialize tool result failed: {e}"), None))
        }
        IpcMethod::ListResources => {
            let list = state.upstream.list_resources().await?;
            serde_json::to_value(list)
                .map_err(|e| AppError::server(format!("Serialize resources failed: {e}"), None))
        }
        IpcMethod::ListResourceTemplates => {
            let list = state.upstream.list_resource_templates().await?;
            serde_json::to_value(list)
                .map_err(|e| AppError::server(format!("Serialize templates failed: {e}"), None))
        }
        IpcMethod::ReadResource { uri } => {
            let res = state.upstream.read_resource(&uri).await?;
            serde_json::to_value(res)
                .map_err(|e| AppError::server(format!("Serialize resource failed: {e}"), None))
        }
        IpcMethod::SubscribeResource { uri, abs_path } => {
            let path = Path::new(&abs_path);
            if let Some(parent) = path.parent()
                && !parent.exists()
            {
                return Err(AppError::usage(
                    format!(
                        "Subscription target directory `{}` does not exist.",
                        parent.display()
                    ),
                    Some("Create the parent directory before subscribing.".into()),
                ));
            }
            state.upstream.subscribe_resource(&uri).await?;
            let read_res = state.upstream.read_resource(&uri).await?;
            let bytes = extract_resource_bytes(&read_res);
            atomic_write_bytes(path, &bytes, false)?;
            let sub_rec = ResourceSubscriptionRecord {
                uri: uri.clone(),
                abs_path: abs_path.clone(),
            };
            {
                let mut subs = state.subscriptions.write().await;
                subs.retain(|s| !(s.uri == uri && s.abs_path == abs_path));
                subs.push(sub_rec.clone());
            }
            state.store.update_sessions(|reg| {
                if let Some(rec) = reg.sessions.get_mut(&state.frame.session_name) {
                    rec.subscriptions
                        .retain(|s| !(s.uri == uri && s.abs_path == abs_path));
                    rec.subscriptions.push(sub_rec);
                }
                Ok(())
            })?;
            Ok(json!({ "uri": uri, "file": abs_path, "bytes": bytes.len() }))
        }
        IpcMethod::UnsubscribeResource { uri } => {
            state.upstream.unsubscribe_resource(&uri).await?;
            {
                let mut subs = state.subscriptions.write().await;
                subs.retain(|s| s.uri != uri);
            }
            state.store.update_sessions(|reg| {
                if let Some(rec) = reg.sessions.get_mut(&state.frame.session_name) {
                    rec.subscriptions.retain(|s| s.uri != uri);
                }
                Ok(())
            })?;
            Ok(json!({ "uri": uri, "unsubscribed": true }))
        }
        IpcMethod::ListPrompts => {
            let list = state.upstream.list_prompts().await?;
            serde_json::to_value(list)
                .map_err(|e| AppError::server(format!("Serialize prompts failed: {e}"), None))
        }
        IpcMethod::GetPrompt { name, arguments } => {
            let res = state.upstream.get_prompt(&name, arguments).await?;
            serde_json::to_value(res)
                .map_err(|e| AppError::server(format!("Serialize prompt failed: {e}"), None))
        }
        IpcMethod::Complete { params } => {
            let res = state.upstream.complete(params).await?;
            serde_json::to_value(res)
                .map_err(|e| AppError::server(format!("Serialize completion failed: {e}"), None))
        }
        IpcMethod::Shutdown => {
            let _ = state.shutdown_tx.try_send(());
            Ok(json!({ "shutdown": true }))
        }
    }
}

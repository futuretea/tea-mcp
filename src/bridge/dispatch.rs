use std::path::Path;

use serde::Serialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::error::AppError;
use crate::storage::atomic_write_bytes;
use crate::storage::sessions::ResourceSubscriptionRecord;

use super::protocol::{IpcError, IpcMethod, IpcResponse, WireRequest, extract_resource_bytes};
use super::state::BridgeState;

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
    let resp = match serde_json::from_str::<WireRequest>(line.trim()) {
        Ok(WireRequest {
            request: req,
            tool_name,
        }) => match dispatch_ipc(&state, req.payload, tool_name).await {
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
        },
        Err(e) => IpcResponse {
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
        },
    };
    if let Ok(mut out) = serde_json::to_string(&resp) {
        out.push('\n');
        let _ = write_half.write_all(out.as_bytes()).await;
        let _ = write_half.flush().await;
    }
}

fn serialize_ipc<T: Serialize>(value: T, label: &str) -> Result<Value, AppError> {
    serde_json::to_value(value)
        .map_err(|e| AppError::server(format!("Serialize {label} failed: {e}"), None))
}

async fn handle_subscribe_resource(
    state: &BridgeState,
    uri: String,
    abs_path: String,
) -> Result<Value, AppError> {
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

async fn handle_unsubscribe_resource(state: &BridgeState, uri: String) -> Result<Value, AppError> {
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

async fn dispatch_resource_or_prompt(
    state: &BridgeState,
    method: IpcMethod,
) -> Result<Value, AppError> {
    match method {
        IpcMethod::ListResources => {
            serialize_ipc(state.upstream.list_resources().await?, "resources")
        }
        IpcMethod::ListResourceTemplates => {
            serialize_ipc(state.upstream.list_resource_templates().await?, "templates")
        }
        IpcMethod::ReadResource { uri } => {
            serialize_ipc(state.upstream.read_resource(&uri).await?, "resource")
        }
        IpcMethod::SubscribeResource { uri, abs_path } => {
            handle_subscribe_resource(state, uri, abs_path).await
        }
        IpcMethod::UnsubscribeResource { uri } => handle_unsubscribe_resource(state, uri).await,
        IpcMethod::ListPrompts => serialize_ipc(state.upstream.list_prompts().await?, "prompts"),
        IpcMethod::GetPrompt { name, arguments } => {
            serialize_ipc(state.upstream.get_prompt(&name, arguments).await?, "prompt")
        }
        IpcMethod::Complete { params } => {
            serialize_ipc(state.upstream.complete(params).await?, "completion")
        }
        _ => unreachable!("handled in dispatch_ipc"),
    }
}

async fn dispatch_ipc(
    state: &BridgeState,
    method: IpcMethod,
    tool_name: Option<String>,
) -> Result<Value, AppError> {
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
        IpcMethod::ListTools => match tool_name {
            Some(name) => {
                let tool = state.upstream.get_tool(&name).await?;
                serialize_ipc(tool.as_slice(), "tools")
            }
            None => serialize_ipc(state.upstream.list_tools().await?, "tools"),
        },
        IpcMethod::CallTool { name, arguments } => serialize_ipc(
            state.upstream.call_tool(&name, arguments).await?,
            "tool result",
        ),
        IpcMethod::Shutdown => {
            let _ = state.shutdown_tx.try_send(());
            Ok(json!({ "shutdown": true }))
        }
        other => dispatch_resource_or_prompt(state, other).await,
    }
}

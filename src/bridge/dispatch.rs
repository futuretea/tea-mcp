use std::path::Path;
use std::sync::{Arc, RwLock as StdRwLock};

use serde::Serialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::broadcast;

use crate::error::{AppError, redact_text};
use crate::mcp::McpNotification;
use crate::proxy::redact::redact_json_value;
use crate::storage::atomic_write_bytes;
use crate::storage::sessions::ResourceSubscriptionRecord;

use super::protocol::{
    BridgeEvent, IpcError, IpcMethod, IpcResponse, WireRequest, extract_resource_bytes,
};
use super::state::{BridgeState, snapshot_secrets};

fn redact_ipc_value_with_secrets(
    secrets_lock: &Arc<StdRwLock<Vec<String>>>,
    mut val: Value,
) -> Value {
    let secrets = snapshot_secrets(secrets_lock);
    let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    redact_json_value(&mut val, &refs);
    val
}

fn redact_ipc_error(secrets_lock: &Arc<StdRwLock<Vec<String>>>, mut err: IpcError) -> IpcError {
    let secrets = snapshot_secrets(secrets_lock);
    let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    err.message = redact_text(&err.message, &refs);
    err.hint = err.hint.map(|h| redact_text(&h, &refs));
    err
}

fn notification_to_bridge_event(notif: McpNotification) -> Option<BridgeEvent> {
    match notif {
        McpNotification::ToolsListChanged => Some(BridgeEvent::ToolsListChanged),
        McpNotification::ResourcesListChanged => Some(BridgeEvent::ResourcesListChanged),
        McpNotification::PromptsListChanged => Some(BridgeEvent::PromptsListChanged),
        McpNotification::ResourceUpdated { uri } => Some(BridgeEvent::ResourceUpdated { uri }),
        McpNotification::LogMessage { .. } => None,
    }
}

async fn write_json_line(
    write_half: &mut tokio::io::WriteHalf<interprocess::local_socket::tokio::Stream>,
    val: &impl Serialize,
) -> bool {
    let Ok(mut line) = serde_json::to_string(val) else {
        return true;
    };
    line.push('\n');
    write_half.write_all(line.as_bytes()).await.is_ok() && write_half.flush().await.is_ok()
}

async fn stream_bridge_events(
    mut reader: BufReader<tokio::io::ReadHalf<interprocess::local_socket::tokio::Stream>>,
    mut write_half: tokio::io::WriteHalf<interprocess::local_socket::tokio::Stream>,
    mut rx: broadcast::Receiver<McpNotification>,
    secrets_lock: Arc<StdRwLock<Vec<String>>>,
) {
    let ack = IpcResponse {
        id: String::new(),
        ok: true,
        data: Some(json!({ "subscribed": true })),
        error: None,
    };
    if !write_json_line(&mut write_half, &ack).await {
        return;
    }
    let mut peer_probe = String::new();
    loop {
        peer_probe.clear();
        tokio::select! {
            read_res = reader.read_line(&mut peer_probe) => {
                match read_res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => continue,
                }
            }
            recv_res = rx.recv() => {
                match recv_res {
                    Ok(notif) => {
                        let Some(evt) = notification_to_bridge_event(notif) else {
                            continue;
                        };
                        if let Ok(val) = serde_json::to_value(&evt) {
                            let safe = redact_ipc_value_with_secrets(&secrets_lock, val);
                            if !write_json_line(&mut write_half, &safe).await {
                                break;
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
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
    let parsed = serde_json::from_str::<WireRequest>(line.trim());
    if let Ok(WireRequest {
        request:
            super::protocol::IpcRequest {
                payload: IpcMethod::SubscribeEvents,
                ..
            },
        ..
    }) = &parsed
    {
        let rx = state.events_tx.subscribe();
        let secrets_lock = Arc::clone(&state.secrets);
        drop(state);
        stream_bridge_events(reader, write_half, rx, secrets_lock).await;
        return;
    }
    let resp = match parsed {
        Ok(WireRequest {
            request: req,
            tool_name,
        }) => match dispatch_ipc(&state, req.payload, tool_name).await {
            Ok(data) => IpcResponse {
                id: req.id,
                ok: true,
                data: Some(redact_ipc_value_with_secrets(&state.secrets, data)),
                error: None,
            },
            Err(err) => IpcResponse {
                id: req.id,
                ok: false,
                data: None,
                error: Some(redact_ipc_error(&state.secrets, IpcError::from(&err))),
            },
        },
        Err(e) => IpcResponse {
            id: String::new(),
            ok: false,
            data: None,
            error: Some(redact_ipc_error(
                &state.secrets,
                IpcError {
                    code: 1,
                    category: "ipc".into(),
                    message: format!("Malformed IPC request: {e}"),
                    retryable: false,
                    hint: None,
                },
            )),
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
        IpcMethod::ServerMetadata => {
            let caps = state.upstream.server_capabilities();
            let has_resources = caps.get("resources").is_some_and(|v| !v.is_null());
            Ok(json!({
                "session": state.frame.session_name,
                "protocolVersion": state.upstream.protocol_version(),
                "serverInfo": state.upstream.server_info(),
                "capabilities": caps,
                "instructions": state.upstream.server_instructions(),
                "hasResources": has_resources,
            }))
        }
        IpcMethod::SubscribeEvents => unreachable!("handled before dispatch_ipc"),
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

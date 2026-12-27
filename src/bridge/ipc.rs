use std::time::Duration;

use interprocess::local_socket::tokio::Stream;
use interprocess::local_socket::tokio::prelude::*;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::error::AppError;

use super::protocol::{IpcResponse, WireRequest, to_socket_name};

pub(super) enum IpcCallFailure {
    PreSendConnect(AppError),
    PostSend(AppError),
}

impl IpcCallFailure {
    pub(super) fn into_app_error(self, session_name: &str, idempotent: bool) -> AppError {
        let mut err = match self {
            Self::PreSendConnect(e) | Self::PostSend(e) => e,
        };
        if !idempotent {
            err.retryable = false;
            if err.hint.is_none() {
                err.hint = Some(format!(
                    "Non-idempotent call was NOT replayed. Inspect `tea-mcp session logs {session_name}`."
                ));
            }
        }
        err
    }
}

async fn connect_ipc_stream(endpoint: &str, timeout: Duration) -> Result<Stream, IpcCallFailure> {
    let name = to_socket_name(endpoint).map_err(|e| {
        IpcCallFailure::PreSendConnect(AppError::network(
            "ipc_name",
            format!("Invalid IPC endpoint `{endpoint}`: {e}"),
            false,
            None,
        ))
    })?;
    tokio::time::timeout(timeout, Stream::connect(name))
        .await
        .map_err(|_| {
            IpcCallFailure::PreSendConnect(AppError::network(
                "ipc_connect_timeout",
                "Timed out connecting to local Bridge IPC.",
                false,
                None,
            ))
        })?
        .map_err(|e| {
            IpcCallFailure::PreSendConnect(AppError::network(
                "ipc_connect",
                format!("Failed to connect to local Bridge IPC: {e}"),
                false,
                None,
            ))
        })
}

fn decode_ipc_response(resp_line: &str) -> Result<Value, IpcCallFailure> {
    let resp: IpcResponse = serde_json::from_str(resp_line.trim()).map_err(|e| {
        IpcCallFailure::PostSend(AppError::server(
            format!("Malformed IPC response from Bridge: {e}"),
            None,
        ))
    })?;
    if resp.ok {
        Ok(resp.data.unwrap_or(Value::Null))
    } else {
        let err = resp
            .error
            .map(super::protocol::IpcError::into_app_error)
            .unwrap_or_else(|| AppError::server("Unknown Bridge error", None));
        Err(IpcCallFailure::PostSend(err))
    }
}

pub(super) async fn send_raw_ipc(
    endpoint: &str,
    req: &WireRequest,
    timeout: Duration,
) -> Result<Value, IpcCallFailure> {
    let stream = connect_ipc_stream(endpoint, timeout).await?;
    let mut encoded = serde_json::to_string(req).map_err(|e| {
        IpcCallFailure::PreSendConnect(AppError::server(
            format!("Failed to encode IPC request: {e}"),
            None,
        ))
    })?;
    encoded.push('\n');

    let (read_half, mut write_half) = tokio::io::split(stream);
    write_half
        .write_all(encoded.as_bytes())
        .await
        .map_err(|e| {
            IpcCallFailure::PostSend(AppError::network(
                "ipc_write",
                format!("IPC write failed: {e}"),
                false,
                None,
            ))
        })?;
    write_half.flush().await.ok();

    let mut reader = BufReader::new(read_half);
    let mut resp_line = String::new();
    let n = tokio::time::timeout(timeout, reader.read_line(&mut resp_line))
        .await
        .map_err(|_| {
            IpcCallFailure::PostSend(AppError::network(
                "ipc_timeout",
                "Bridge IPC request timed out waiting for response.",
                false,
                None,
            ))
        })?
        .map_err(|e| {
            IpcCallFailure::PostSend(AppError::network(
                "ipc_read",
                format!("Bridge IPC connection dropped while awaiting response: {e}"),
                false,
                None,
            ))
        })?;
    if n == 0 {
        return Err(IpcCallFailure::PostSend(AppError::network(
            "ipc_eof",
            "Bridge closed IPC connection before sending a response.",
            false,
            None,
        )));
    }
    decode_ipc_response(&resp_line)
}

pub(super) async fn open_event_stream(
    endpoint: &str,
    timeout: Duration,
) -> Result<BufReader<tokio::io::ReadHalf<Stream>>, IpcCallFailure> {
    let stream = connect_ipc_stream(endpoint, timeout).await?;
    let req = WireRequest::new(true, super::protocol::IpcMethod::SubscribeEvents);
    let mut encoded = serde_json::to_string(&req).map_err(|e| {
        IpcCallFailure::PreSendConnect(AppError::server(
            format!("Failed to encode event subscribe request: {e}"),
            None,
        ))
    })?;
    encoded.push('\n');
    let (read_half, mut write_half) = tokio::io::split(stream);
    write_half
        .write_all(encoded.as_bytes())
        .await
        .map_err(|e| {
            IpcCallFailure::PostSend(AppError::network(
                "ipc_write",
                format!("IPC event subscribe write failed: {e}"),
                false,
                None,
            ))
        })?;
    write_half.flush().await.ok();
    let mut reader = BufReader::new(read_half);
    let mut ack_line = String::new();
    let n = tokio::time::timeout(timeout, reader.read_line(&mut ack_line))
        .await
        .map_err(|_| {
            IpcCallFailure::PostSend(AppError::network(
                "ipc_timeout",
                "Timed out waiting for Bridge event stream acknowledgement.",
                false,
                None,
            ))
        })?
        .map_err(|e| {
            IpcCallFailure::PostSend(AppError::network(
                "ipc_read",
                format!("Bridge event stream dropped before ack: {e}"),
                false,
                None,
            ))
        })?;
    if n == 0 {
        return Err(IpcCallFailure::PostSend(AppError::network(
            "ipc_eof",
            "Bridge closed event stream before ack.",
            false,
            None,
        )));
    }
    decode_ipc_response(&ack_line)?;
    Ok(reader)
}

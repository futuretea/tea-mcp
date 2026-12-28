use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use base64::Engine;
use chrono::Utc;
use rmcp::model::{CompleteRequestParams, ReadResourceResult, ResourceContents};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::cli::args::CredentialStoreChoice;
use crate::error::{AppError, ExitStatus, RedactedSecret, redact_text};
use crate::mcp::{push_env_secret_variants, push_header_secret_variants, push_secret_variants};
use crate::storage::sessions::{ResourceSubscriptionRecord, SessionTargetSpec};

const MAX_LOG_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeBootstrapFrame {
    pub session_name: String,
    pub instance_id: String,
    pub state_dir: PathBuf,
    pub target: SessionTargetSpec,
    #[serde(default)]
    pub headers: HashMap<String, RedactedSecret>,
    #[serde(default)]
    pub env: HashMap<String, RedactedSecret>,
    pub profile: Option<String>,
    pub profile_server_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_provider: Option<String>,
    pub insecure: bool,
    pub timeout_secs: u64,
    pub proxy_bind: Option<String>,
    pub proxy_bearer_token: Option<RedactedSecret>,
    #[serde(default)]
    pub subscriptions: Vec<ResourceSubscriptionRecord>,
    pub credential_store_choice: Option<CredentialStoreChoice>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_fingerprint: Option<String>,
}

impl BridgeBootstrapFrame {
    pub fn collect_secrets(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (k, v) in &self.headers {
            push_header_secret_variants(&mut out, k, v.expose());
        }
        for (k, v) in &self.env {
            push_env_secret_variants(&mut out, k, v.expose());
        }
        if let Some(tok) = &self.proxy_bearer_token {
            push_secret_variants(&mut out, tok.expose());
        }
        out
    }

    pub fn has_secrets(&self) -> bool {
        !self.headers.is_empty() || !self.env.is_empty() || self.proxy_bearer_token.is_some()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum IpcMethod {
    Status,
    ServerMetadata,
    SubscribeEvents,
    Ping,
    SetLogLevel {
        level: String,
    },
    ListTools,
    CallTool {
        name: String,
        arguments: Option<Map<String, Value>>,
    },
    ListResources,
    ListResourceTemplates,
    ReadResource {
        uri: String,
    },
    SubscribeResource {
        uri: String,
        abs_path: String,
    },
    UnsubscribeResource {
        uri: String,
    },
    ListPrompts,
    GetPrompt {
        name: String,
        arguments: Option<Map<String, Value>>,
    },
    Complete {
        params: CompleteRequestParams,
    },
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcRequest {
    pub id: String,
    pub idempotent: bool,
    pub payload: IpcMethod,
}

/// Older bridges ignore the optional list filter and return the full array.
#[derive(Serialize, Deserialize)]
pub(super) struct WireRequest {
    #[serde(flatten)]
    pub request: IpcRequest,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
}

impl WireRequest {
    pub fn new(idempotent: bool, payload: IpcMethod) -> Self {
        Self {
            request: IpcRequest {
                id: uuid::Uuid::new_v4().to_string(),
                idempotent,
                payload,
            },
            tool_name: None,
        }
    }
}

#[test]
fn list_tools_wire_format_is_compatible_in_both_directions() {
    let old = r#"{"id":"1","idempotent":true,"payload":{"method":"list_tools"}}"#;
    let mut req: WireRequest = serde_json::from_str(old).unwrap();
    assert!(req.tool_name.is_none());
    assert_eq!(
        serde_json::to_value(&req).unwrap(),
        serde_json::from_str::<Value>(old).unwrap()
    );
    req.tool_name = Some("search".into());
    let filtered = serde_json::to_value(req).unwrap();
    assert_eq!(filtered["tool_name"], "search");
    let legacy: IpcRequest = serde_json::from_value(filtered).unwrap();
    assert!(legacy.idempotent);
    assert!(matches!(legacy.payload, IpcMethod::ListTools));
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcError {
    pub code: u8,
    pub category: String,
    pub message: String,
    pub retryable: bool,
    pub hint: Option<String>,
}

impl From<&AppError> for IpcError {
    fn from(err: &AppError) -> Self {
        Self {
            code: err.exit.as_u8(),
            category: err.category.clone(),
            message: err.message.clone(),
            retryable: err.retryable,
            hint: err.hint.clone(),
        }
    }
}

impl IpcError {
    pub fn into_app_error(self) -> AppError {
        let exit = match self.code {
            0 => ExitStatus::Success,
            1 => ExitStatus::Usage,
            2 => ExitStatus::Server,
            3 => ExitStatus::Network,
            4 => ExitStatus::Auth,
            5 => ExitStatus::NotFound,
            6 => ExitStatus::Pending,
            130 => ExitStatus::Cancelled,
            _ => ExitStatus::Server,
        };
        AppError {
            exit,
            category: self.category,
            message: self.message,
            retryable: self.retryable,
            hint: self.hint,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcResponse {
    pub id: String,
    pub ok: bool,
    pub data: Option<Value>,
    pub error: Option<IpcError>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeLogEntry {
    pub timestamp: String,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum BridgeEvent {
    ToolsListChanged,
    ResourcesListChanged,
    PromptsListChanged,
    ResourceUpdated { uri: String },
}

pub fn append_redacted_log(log_path: &Path, level: &str, message: &str, secrets: &[String]) {
    if let Some(parent) = log_path.parent()
        && !parent.exists()
    {
        let _ = crate::paths::create_private_dir(parent);
    }
    if let Ok(meta) = std::fs::metadata(log_path)
        && meta.len() >= MAX_LOG_BYTES
    {
        let _ = std::fs::write(log_path, b"");
    }
    let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    let entry = BridgeLogEntry {
        timestamp: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        level: level.to_string(),
        message: redact_text(message, &refs),
    };
    if let Ok(line) = serde_json::to_string(&entry)
        && let Ok(mut file) = OpenOptions::new().create(true).append(true).open(log_path)
    {
        let _ = writeln!(file, "{line}");
    }
}

pub fn extract_resource_bytes(result: &ReadResourceResult) -> Vec<u8> {
    let mut out = Vec::new();
    for item in &result.contents {
        match item {
            ResourceContents::TextResourceContents { text, .. } => {
                out.extend_from_slice(text.as_bytes());
            }
            ResourceContents::BlobResourceContents { blob, .. } => {
                if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(blob) {
                    out.extend_from_slice(&decoded);
                } else {
                    out.extend_from_slice(blob.as_bytes());
                }
            }
            _ => {}
        }
    }
    out
}

pub fn to_socket_name(endpoint: &str) -> io::Result<interprocess::local_socket::Name<'static>> {
    #[cfg(windows)]
    {
        use interprocess::local_socket::{GenericNamespaced, ToNsName};
        let clean = endpoint.strip_prefix(r"\\.\pipe\").unwrap_or(endpoint);
        clean.to_string().to_ns_name::<GenericNamespaced>()
    }
    #[cfg(not(windows))]
    {
        use interprocess::local_socket::{GenericFilePath, ToFsName};
        endpoint.to_string().to_fs_name::<GenericFilePath>()
    }
}

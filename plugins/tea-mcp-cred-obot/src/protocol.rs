use std::collections::BTreeMap;
use std::io::Write;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const API_VERSION: &str = "tea-mcp.credential/v1";
pub const REQUEST_KIND: &str = "CredentialRequest";
pub const RESPONSE_KIND: &str = "CredentialResponse";
pub const MAX_STDIN_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Get,
    Login,
    Logout,
    Status,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ResourceKind {
    Registry,
    McpServer,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialRequest {
    pub api_version: String,
    pub kind: String,
    pub action: Action,
    pub spec: CredentialRequestSpec,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialRequestSpec {
    pub resource_url: String,
    pub origin: String,
    #[serde(default)]
    pub profile: String,
    pub resource_kind: ResourceKind,
    #[serde(default)]
    pub interactive: bool,
    #[serde(default)]
    pub no_open: bool,
    #[serde(default)]
    pub progress_jsonl: bool,
    #[serde(default)]
    pub insecure: bool,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub config: Value,
    #[serde(default)]
    pub previous_error: Option<String>,
}

fn default_timeout_secs() -> u64 {
    300
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialResponse {
    pub api_version: String,
    pub kind: String,
    pub status: CredentialStatus,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialStatus {
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub headers: Option<BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cacheable: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub removed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

impl CredentialResponse {
    pub fn authenticated(
        token: String,
        expires_at: Option<DateTime<Utc>>,
        cacheable: bool,
        scopes: Vec<String>,
        account: Option<String>,
    ) -> Self {
        Self {
            api_version: API_VERSION.to_string(),
            kind: RESPONSE_KIND.to_string(),
            status: CredentialStatus {
                state: "authenticated",
                token: Some(token),
                token_type: Some("Bearer".to_string()),
                headers: None,
                expires_at,
                cacheable: Some(cacheable),
                scopes,
                account,
                removed: None,
                message: None,
                hint: None,
            },
        }
    }

    pub fn needs_login(message: impl Into<String>, hint: Option<String>) -> Self {
        Self {
            api_version: API_VERSION.to_string(),
            kind: RESPONSE_KIND.to_string(),
            status: CredentialStatus {
                state: "needs_login",
                token: None,
                token_type: None,
                headers: None,
                expires_at: None,
                cacheable: None,
                scopes: vec![],
                account: None,
                removed: None,
                message: Some(message.into()),
                hint,
            },
        }
    }

    pub fn logged_out(removed: bool) -> Self {
        Self {
            api_version: API_VERSION.to_string(),
            kind: RESPONSE_KIND.to_string(),
            status: CredentialStatus {
                state: "logged_out",
                token: None,
                token_type: None,
                headers: None,
                expires_at: None,
                cacheable: None,
                scopes: vec![],
                account: None,
                removed: Some(removed),
                message: None,
                hint: None,
            },
        }
    }

    pub fn error(message: impl Into<String>, hint: Option<String>) -> Self {
        Self {
            api_version: API_VERSION.to_string(),
            kind: RESPONSE_KIND.to_string(),
            status: CredentialStatus {
                state: "error",
                token: None,
                token_type: None,
                headers: None,
                expires_at: None,
                cacheable: None,
                scopes: vec![],
                account: None,
                removed: None,
                message: Some(message.into()),
                hint,
            },
        }
    }
}

pub fn emit_device_code_progress(
    progress_jsonl: bool,
    verification_uri: &str,
    user_code: &str,
    expires_in: u64,
    provider_label: &str,
) {
    let mut stderr = std::io::stderr().lock();
    if progress_jsonl {
        let line = json!({
            "event": "device_code",
            "verificationUri": verification_uri,
            "userCode": user_code,
            "expiresIn": expires_in,
            "message": format!("Authorize via {provider_label}: enter code {user_code}"),
        });
        let _ = writeln!(stderr, "{line}");
    } else {
        let _ = writeln!(
            stderr,
            "Authenticate with Obot ({provider_label}):\n  Code: {user_code}\n  URL:  {verification_uri}"
        );
    }
    let _ = stderr.flush();
}

pub fn emit_status_progress(progress_jsonl: bool, message: &str) {
    let mut stderr = std::io::stderr().lock();
    if progress_jsonl {
        let line = json!({
            "event": "status",
            "message": message,
        });
        let _ = writeln!(stderr, "{line}");
    } else {
        let _ = writeln!(stderr, "{message}");
    }
    let _ = stderr.flush();
}

pub fn write_response(resp: &CredentialResponse) -> Result<(), String> {
    let serialized = serde_json::to_string(resp).map_err(|e| format!("serialize response: {e}"))?;
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{serialized}").map_err(|e| format!("write stdout: {e}"))?;
    stdout.flush().map_err(|e| format!("flush stdout: {e}"))
}

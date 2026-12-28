use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use http::header::{HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::auth::callback::validate_authorization_url;
use crate::error::{AppError, RedactedSecret};

pub const EXEC_CREDENTIAL_API_VERSION: &str = "tea-mcp.credential/v1";
pub const EXEC_CREDENTIAL_REQUEST_KIND: &str = "CredentialRequest";
pub const EXEC_CREDENTIAL_RESPONSE_KIND: &str = "CredentialResponse";
pub const MAX_EXEC_STDOUT_BYTES: usize = 256 * 1024;
pub const MAX_EXEC_STDERR_LINE_BYTES: usize = 16 * 1024;
pub const MAX_EXEC_STDERR_BUFFER_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ExecCredentialAction {
    Get,
    Login,
    Logout,
    Status,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ExecResourceKind {
    Registry,
    McpServer,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecCredentialRequestSpec {
    pub resource_url: String,
    pub origin: String,
    pub profile: String,
    pub resource_kind: ExecResourceKind,
    pub interactive: bool,
    pub no_open: bool,
    pub progress_jsonl: bool,
    pub insecure: bool,
    pub timeout_secs: u64,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub config: Map<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecCredentialRequest {
    pub api_version: String,
    pub kind: String,
    pub action: ExecCredentialAction,
    pub spec: ExecCredentialRequestSpec,
}

impl ExecCredentialRequest {
    pub fn new(action: ExecCredentialAction, spec: ExecCredentialRequestSpec) -> Self {
        Self {
            api_version: EXEC_CREDENTIAL_API_VERSION.to_string(),
            kind: EXEC_CREDENTIAL_REQUEST_KIND.to_string(),
            action,
            spec,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExecCredentialState {
    Authenticated,
    NeedsLogin,
    LoggedOut,
    Error,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecCredentialStatus {
    pub state: ExecCredentialState,
    #[serde(default)]
    pub token: Option<RedactedSecret>,
    #[serde(default)]
    pub token_type: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, RedactedSecret>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default = "default_true")]
    pub cacheable: bool,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub account: Option<String>,
    #[serde(default)]
    pub removed: Option<bool>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub hint: Option<String>,
    #[serde(default)]
    pub retryable: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecCredentialResponse {
    pub api_version: String,
    pub kind: String,
    pub status: ExecCredentialStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidatedExecCredential {
    pub token: Option<RedactedSecret>,
    pub token_type: String,
    pub headers: BTreeMap<String, RedactedSecret>,
    pub expires_at: Option<DateTime<Utc>>,
    pub cacheable: bool,
    pub scopes: Vec<String>,
    pub account: Option<String>,
}

impl ValidatedExecCredential {
    pub fn into_http_headers(&self) -> Result<BTreeMap<String, RedactedSecret>, AppError> {
        let mut out = self.headers.clone();
        if let Some(tok) = &self.token
            && !out.keys().any(|k| k.eq_ignore_ascii_case("authorization"))
        {
            let value = format!("{} {}", self.token_type, tok.expose());
            validate_header_pair("Authorization", &value)?;
            out.insert("Authorization".to_string(), RedactedSecret::new(value));
        }
        Ok(out)
    }

    pub fn collect_secret_values(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(tok) = &self.token {
            out.push(tok.expose().to_string());
        }
        for v in self.headers.values() {
            out.push(v.expose().to_string());
        }
        out
    }
}

pub fn parse_credential_response(
    provider_name: &str,
    raw_stdout: &[u8],
) -> Result<ExecCredentialResponse, AppError> {
    let text = std::str::from_utf8(raw_stdout).map_err(|_| {
        AppError::auth(
            format!("Credential provider `{provider_name}` returned non-UTF-8 stdout."),
            Some("Ensure the plugin writes only a single UTF-8 JSON response to stdout.".into()),
        )
    })?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(AppError::auth(
            format!("Credential provider `{provider_name}` returned empty stdout."),
            Some(
                "Ensure the plugin prints a `tea-mcp.credential/v1` JSON object to stdout.".into(),
            ),
        ));
    }
    let resp: ExecCredentialResponse = serde_json::from_str(trimmed).map_err(|e| {
        AppError::auth(
            format!("Credential provider `{provider_name}` returned invalid JSON on stdout: {e}"),
            Some("Check plugin output format against `tea-mcp.credential/v1`.".into()),
        )
    })?;
    if resp.api_version != EXEC_CREDENTIAL_API_VERSION {
        return Err(AppError::auth(
            format!(
                "Credential provider `{provider_name}` returned unsupported apiVersion `{}` (expected `{EXEC_CREDENTIAL_API_VERSION}`).",
                resp.api_version
            ),
            None,
        ));
    }
    if resp.kind != EXEC_CREDENTIAL_RESPONSE_KIND {
        return Err(AppError::auth(
            format!(
                "Credential provider `{provider_name}` returned unexpected kind `{}` (expected `{EXEC_CREDENTIAL_RESPONSE_KIND}`).",
                resp.kind
            ),
            None,
        ));
    }
    Ok(resp)
}

fn validate_token_type(raw: Option<&str>) -> Result<String, AppError> {
    let tt = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Bearer");
    let valid = tt
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !valid || tt.len() > 32 {
        return Err(AppError::auth(
            format!("Credential provider returned invalid tokenType `{tt}`."),
            None,
        ));
    }
    Ok(tt.to_string())
}

fn validate_header_pair(name: &str, value: &str) -> Result<(), AppError> {
    if name.trim().is_empty() || name.chars().any(|c| c.is_control()) {
        return Err(AppError::auth(
            "Credential provider returned an invalid HTTP header name.",
            None,
        ));
    }
    HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
        AppError::auth(
            format!("Credential provider returned invalid HTTP header name `{name}`."),
            None,
        )
    })?;
    if value.trim().is_empty() || value.chars().any(|c| c.is_control()) {
        return Err(AppError::auth(
            format!(
                "Credential provider returned an empty or control-character value for header `{name}`."
            ),
            None,
        ));
    }
    HeaderValue::from_str(value).map_err(|_| {
        AppError::auth(
            format!("Credential provider returned invalid HTTP header value for `{name}`."),
            None,
        )
    })?;
    Ok(())
}

pub fn validate_authenticated_status(
    provider_name: &str,
    status: &ExecCredentialStatus,
) -> Result<ValidatedExecCredential, AppError> {
    let token_type = validate_token_type(status.token_type.as_deref())?;
    let validated_token = if let Some(tok) = &status.token {
        let raw = tok.expose();
        if raw.trim().is_empty() || raw.chars().any(|c| c.is_control()) {
            return Err(AppError::auth(
                format!(
                    "Credential provider `{provider_name}` returned an empty or malformed token."
                ),
                None,
            ));
        }
        validate_header_pair("Authorization", &format!("{token_type} {raw}"))?;
        Some(RedactedSecret::new(raw.to_string()))
    } else {
        None
    };

    let mut headers = BTreeMap::new();
    for (k, v) in &status.headers {
        validate_header_pair(k, v.expose())?;
        headers.insert(k.clone(), RedactedSecret::new(v.expose().to_string()));
    }

    if validated_token.is_none() && headers.is_empty() {
        return Err(AppError::auth(
            format!(
                "Credential provider `{provider_name}` returned state `authenticated` without `token` or `headers`."
            ),
            None,
        ));
    }

    let account = status
        .account
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.chars().any(|c| c.is_control()))
        .map(|s| s.chars().take(128).collect());

    Ok(ValidatedExecCredential {
        token: validated_token,
        token_type,
        headers,
        expires_at: status.expires_at,
        cacheable: status.cacheable,
        scopes: status.scopes.clone(),
        account,
    })
}

fn validate_device_code_event(val: &Value, allow_loopback_http: bool) -> Result<Value, AppError> {
    let uri = val
        .get("verificationUri")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            AppError::auth(
                "Credential provider `device_code` event missing `verificationUri`.",
                None,
            )
        })?;
    let parsed = validate_authorization_url(uri, allow_loopback_http)?;
    let code = val
        .get("userCode")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|c| !c.is_empty() && !c.chars().any(|ch| ch.is_control() || is_bidi_char(ch)))
        .ok_or_else(|| {
            AppError::auth(
                "Credential provider `device_code` event missing valid `userCode`.",
                None,
            )
        })?;
    let mut out = Map::new();
    out.insert("event".into(), Value::String("device_code".into()));
    out.insert(
        "verificationUri".into(),
        Value::String(parsed.as_str().to_string()),
    );
    out.insert("userCode".into(), Value::String(code.to_string()));
    if let Some(exp) = val.get("expiresIn").and_then(Value::as_u64) {
        out.insert("expiresIn".into(), Value::Number(exp.into()));
    }
    if let Some(msg) = val.get("message").and_then(Value::as_str) {
        let safe = sanitize_and_redact_terminal_line(msg, 512);
        if !safe.is_empty() {
            out.insert("message".into(), Value::String(safe));
        }
    }
    Ok(Value::Object(out))
}

fn validate_auth_url_event(val: &Value, allow_loopback_http: bool) -> Result<Value, AppError> {
    let url = val.get("url").and_then(Value::as_str).ok_or_else(|| {
        AppError::auth(
            "Credential provider `authorization_url` event missing `url`.",
            None,
        )
    })?;
    let parsed = validate_authorization_url(url, allow_loopback_http)?;
    let mut out = Map::new();
    out.insert("event".into(), Value::String("authorization_url".into()));
    out.insert("url".into(), Value::String(parsed.as_str().to_string()));
    if let Some(msg) = val.get("message").and_then(Value::as_str) {
        let safe = sanitize_and_redact_terminal_line(msg, 512);
        if !safe.is_empty() {
            out.insert("message".into(), Value::String(safe));
        }
    }
    Ok(Value::Object(out))
}

/// Validate a single `stderr` JSONL progress event emitted by an exec credential provider.
/// Returns `Ok(Some(sanitized_json_line))` for recognized safe progress events, `Ok(None)` for
/// non-JSON diagnostic lines, and `Err` when a recognized progress event contains an unsafe URL
/// or control characters.
pub fn validate_progress_jsonl_line(
    line: &str,
    allow_loopback_http: bool,
) -> Result<Option<Value>, AppError> {
    let trimmed = line.trim();
    if !trimmed.starts_with('{') {
        return Ok(None);
    }
    let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
        return Ok(None);
    };
    let Some(event) = val.get("event").and_then(Value::as_str) else {
        return Ok(None);
    };
    match event {
        "device_code" => validate_device_code_event(&val, allow_loopback_http).map(Some),
        "authorization_url" => validate_auth_url_event(&val, allow_loopback_http).map(Some),
        "status" => {
            let msg = val
                .get("message")
                .and_then(Value::as_str)
                .map(|m| sanitize_and_redact_terminal_line(m, 512))
                .unwrap_or_default();
            if msg.is_empty() {
                return Ok(None);
            }
            let mut out = Map::new();
            out.insert("event".into(), Value::String("status".into()));
            out.insert("message".into(), Value::String(msg));
            Ok(Some(Value::Object(out)))
        }
        _ => Ok(None),
    }
}

fn is_bidi_char(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn skip_ansi_escape(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    let Some(&next) = chars.peek() else {
        return;
    };
    if next == '[' {
        chars.next();
        for ch in chars.by_ref() {
            if ('@'..='~').contains(&ch) {
                break;
            }
        }
    } else if next == ']' {
        chars.next();
        while let Some(ch) = chars.next() {
            if ch == '\x07' || (ch == '\x1b' && chars.peek() == Some(&'\\')) {
                if ch == '\x1b' {
                    chars.next();
                }
                break;
            }
        }
    } else {
        chars.next();
    }
}

/// Strip ANSI escapes, control chars, and BiDi overrides first (without truncating) so
/// word-boundary secret regexes match even when secrets are wrapped in terminal color codes,
/// then redact secrets, then truncate safely at `max_chars`.
pub(crate) fn sanitize_and_redact_terminal_line(input: &str, max_chars: usize) -> String {
    let mut stripped = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            skip_ansi_escape(&mut chars);
            continue;
        }
        if ch.is_control() || is_bidi_char(ch) {
            continue;
        }
        stripped.push(ch);
    }
    let redacted = crate::error::redact_text(&stripped, &[]);
    redacted.chars().take(max_chars).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_validates_authenticated_response_and_rejects_malformed() {
        let ok_json = br#"{"apiVersion":"tea-mcp.credential/v1","kind":"CredentialResponse","status":{"state":"authenticated","token":"demo-token-aaa","expiresAt":"2030-01-01T00:00:00Z"}}"#;
        let parsed = parse_credential_response("demo", ok_json).unwrap();
        let cred = validate_authenticated_status("demo", &parsed.status).unwrap();
        assert_eq!(cred.token_type, "Bearer");
        assert!(cred.cacheable);
        let headers = cred.into_http_headers().unwrap();
        assert_eq!(
            headers.get("Authorization").unwrap().expose(),
            "Bearer demo-token-aaa"
        );

        let bad_ver =
            br#"{"apiVersion":"v2","kind":"CredentialResponse","status":{"state":"needs_login"}}"#;
        assert!(parse_credential_response("demo", bad_ver).is_err());

        let ctrl_tok = br#"{"apiVersion":"tea-mcp.credential/v1","kind":"CredentialResponse","status":{"state":"authenticated","token":"bad\r\nX-Inject: 1"}}"#;
        let parsed_bad = parse_credential_response("demo", ctrl_tok).unwrap();
        assert!(validate_authenticated_status("demo", &parsed_bad.status).is_err());
    }

    #[test]
    fn validates_progress_jsonl_urls_and_rejects_disallowed_schemes() {
        let valid = r#"{"event":"device_code","verificationUri":"https://auth.example.com/device","userCode":"ABCD-EFGH","expiresIn":300}"#;
        let out = validate_progress_jsonl_line(valid, false)
            .unwrap()
            .expect("valid event");
        assert_eq!(out["event"], "device_code");
        assert_eq!(out["userCode"], "ABCD-EFGH");

        let js_uri = r#"{"event":"device_code","verificationUri":"javascript:alert(1)","userCode":"ABCD-EFGH"}"#;
        assert!(validate_progress_jsonl_line(js_uri, true).is_err());

        let http_remote =
            r#"{"event":"authorization_url","url":"http://remote.example.com/login"}"#;
        assert!(validate_progress_jsonl_line(http_remote, true).is_err());

        let http_loopback = r#"{"event":"authorization_url","url":"http://127.0.0.1:8080/login"}"#;
        assert!(
            validate_progress_jsonl_line(http_loopback, true)
                .unwrap()
                .is_some()
        );
        assert!(validate_progress_jsonl_line(http_loopback, false).is_err());

        // Remote-to-loopback HTTPS pivot & embedded credentials must be rejected
        let https_loopback =
            r#"{"event":"authorization_url","url":"https://127.0.0.1:8443/login"}"#;
        assert!(validate_progress_jsonl_line(https_loopback, false).is_err());
        let cred_url =
            r#"{"event":"authorization_url","url":"https://user:pass@auth.example.com/login"}"#;
        assert!(validate_progress_jsonl_line(cred_url, true).is_err());

        // Status/device_code messages must redact bearer secrets and strip ANSI/BiDi controls
        let leaky_status = r#"{"event":"status","message":"Wait \u001b[31mBearer super-secret-tok-999\u001b[0m \u202eok"}"#;
        let sanitized = validate_progress_jsonl_line(leaky_status, false)
            .unwrap()
            .expect("status event");
        let msg = sanitized["message"].as_str().unwrap();
        assert!(!msg.contains("super-secret-tok-999"));
        assert!(!msg.contains('\x1b'));
        assert!(!msg.contains('\u{202e}'));
    }
}

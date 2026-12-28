use regex::Regex;
use serde::Serialize;
use std::fmt;
use std::sync::OnceLock;
use thiserror::Error;

/// Exit codes per CLI contract (0/1/2/3/4/5/6/130).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitStatus {
    Success = 0,
    Usage = 1,
    Server = 2,
    Network = 3,
    Auth = 4,
    NotFound = 5,
    Pending = 6,
    Cancelled = 130,
}

impl ExitStatus {
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Wrapper ensuring secrets never leak through Debug or Display.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct RedactedSecret(String);

impl RedactedSecret {
    pub fn new(secret: impl Into<String>) -> Self {
        Self(secret.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[derive(Debug, Error)]
#[error("{message}")]
pub struct AppError {
    pub exit: ExitStatus,
    pub category: String,
    pub message: String,
    pub retryable: bool,
    pub hint: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct JsonErrorEnvelope {
    pub error: JsonErrorBody,
}

#[derive(Debug, Serialize)]
pub struct JsonErrorBody {
    pub code: u8,
    pub category: String,
    pub message: String,
    pub retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

impl AppError {
    pub fn usage(message: impl Into<String>, hint: Option<String>) -> Self {
        Self {
            exit: ExitStatus::Usage,
            category: "usage".into(),
            message: message.into(),
            retryable: false,
            hint,
        }
    }

    pub fn server(message: impl Into<String>, hint: Option<String>) -> Self {
        Self {
            exit: ExitStatus::Server,
            category: "server".into(),
            message: message.into(),
            retryable: false,
            hint,
        }
    }

    pub fn network(
        category: impl Into<String>,
        message: impl Into<String>,
        retryable: bool,
        hint: Option<String>,
    ) -> Self {
        Self {
            exit: ExitStatus::Network,
            category: category.into(),
            message: message.into(),
            retryable,
            hint,
        }
    }

    pub fn auth(message: impl Into<String>, hint: Option<String>) -> Self {
        Self {
            exit: ExitStatus::Auth,
            category: "auth".into(),
            message: message.into(),
            retryable: false,
            hint,
        }
    }

    pub fn not_found(message: impl Into<String>, hint: Option<String>) -> Self {
        Self {
            exit: ExitStatus::NotFound,
            category: "not_found".into(),
            message: message.into(),
            retryable: false,
            hint,
        }
    }

    pub fn cancelled(message: impl Into<String>) -> Self {
        Self {
            exit: ExitStatus::Cancelled,
            category: "cancelled".into(),
            message: message.into(),
            retryable: false,
            hint: None,
        }
    }

    pub fn render_stderr(&self, json_mode: bool, secrets: &[&str]) -> String {
        let message = redact_text(&self.message, secrets);
        let hint = self.hint.as_deref().map(|h| redact_text(h, secrets));
        if json_mode {
            let envelope = JsonErrorEnvelope {
                error: JsonErrorBody {
                    code: self.exit.as_u8(),
                    category: self.category.clone(),
                    message,
                    retryable: self.retryable,
                    hint,
                },
            };
            serde_json::to_string(&envelope).unwrap_or_else(|_| {
                format!(
                    r#"{{"error":{{"code":{},"category":"internal","message":"failed to serialize error","retryable":false}}}}"#,
                    self.exit.as_u8()
                )
            })
        } else {
            let mut out = format!("Error [{}]: {}", self.category, message);
            if let Some(h) = hint {
                out.push_str("\nNext step: ");
                out.push_str(&h);
            }
            out
        }
    }
}

fn bearer_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{4,})").expect("valid regex")
    })
}

fn auth_header_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(Authorization|Proxy-Authorization|X-Api-Key)\s*:\s*[^\s,;]+")
            .expect("valid regex")
    })
}

/// Mask known secret literals and common Authorization/Bearer header tokens.
pub fn redact_text(input: &str, secrets: &[&str]) -> String {
    let mut text = input.to_string();
    for secret in secrets {
        if !secret.is_empty() {
            text = text.replace(secret, "[REDACTED]");
        }
    }
    text = bearer_regex()
        .replace_all(&text, |caps: &regex::Captures| {
            let scheme = &caps[1];
            let candidate = &caps[2];
            let trimmed = candidate.trim_end_matches(['.', ',', ';', ':']);
            if matches!(
                trimmed.to_ascii_lowercase().as_str(),
                "token" | "tokens" | "auth" | "header" | "headers" | "scheme" | "credentials"
            ) {
                caps[0].to_string()
            } else {
                format!("{scheme} [REDACTED]")
            }
        })
        .into_owned();
    text = auth_header_regex()
        .replace_all(&text, "$1: [REDACTED]")
        .into_owned();
    text
}

/// Minimum character count for raw literal substring redaction so short flags
/// (`"1"`, `"0"`, `"true"`, `"false"`, `"info"`, `"debug"`, `"8080"`) never corrupt
/// arbitrary paths, numbers, or tool outputs with `[REDACTED]`.
const MIN_SECRET_LITERAL_LEN: usize = 6;

fn is_non_secret_header_name(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "accept"
            | "accept-charset"
            | "accept-encoding"
            | "accept-language"
            | "cache-control"
            | "content-language"
            | "content-type"
            | "origin"
            | "pragma"
            | "user-agent"
    )
}

fn is_non_secret_env_name(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_uppercase().as_str(),
        "PATH"
            | "HOME"
            | "USERPROFILE"
            | "USER"
            | "USERNAME"
            | "LOGNAME"
            | "SHELL"
            | "PWD"
            | "OLDPWD"
            | "TMPDIR"
            | "TEMP"
            | "TMP"
            | "TERM"
            | "COLORTERM"
            | "NO_COLOR"
            | "FORCE_COLOR"
            | "LANG"
            | "LANGUAGE"
            | "LC_ALL"
            | "LC_CTYPE"
            | "TZ"
            | "NODE_ENV"
            | "RUST_LOG"
            | "RUST_BACKTRACE"
            | "LOG_LEVEL"
            | "DEBUG"
            | "CI"
    )
}

pub fn push_secret_variants(out: &mut Vec<String>, raw: &str) {
    let trimmed = raw.trim();
    if trimmed.chars().count() < MIN_SECRET_LITERAL_LEN {
        return;
    }
    out.push(trimmed.to_string());
    for prefix in ["Bearer ", "bearer ", "Basic ", "basic ", "Token ", "token "] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            let tok = rest.trim();
            if tok.chars().count() >= MIN_SECRET_LITERAL_LEN {
                out.push(tok.to_string());
            }
        }
    }
}

pub fn push_header_secret_variants(out: &mut Vec<String>, name: &str, raw: &str) {
    if !is_non_secret_header_name(name) {
        push_secret_variants(out, raw);
    }
}

pub fn push_env_secret_variants(out: &mut Vec<String>, name: &str, raw: &str) {
    if !is_non_secret_env_name(name) {
        push_secret_variants(out, raw);
    }
}

pub fn register_secret_in_sink(sink: &std::sync::RwLock<Vec<String>>, raw: &str) {
    let mut variants = Vec::new();
    push_secret_variants(&mut variants, raw);
    if variants.is_empty() {
        return;
    }
    if let Ok(mut guard) = sink.write() {
        for v in variants {
            if !guard.contains(&v) {
                guard.push(v);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacted_secret_never_exposes_plaintext_in_debug_or_display() {
        let secret = RedactedSecret::new("super-secret-token-999");
        assert_eq!(format!("{secret}"), "[REDACTED]");
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert!(!format!("{secret}").contains("super-secret"));
    }

    #[test]
    fn render_stderr_redacts_secrets_and_emits_structured_json_in_json_mode() {
        let err = AppError::network(
            "network_interrupted",
            "Request failed with Bearer tok_live_abc123",
            false,
            Some("Inspect logs: tea-mcp session logs demo".into()),
        );
        let rendered = err.render_stderr(true, &["tok_live_abc123"]);
        assert!(!rendered.contains("tok_live_abc123"));
        let parsed: serde_json::Value = serde_json::from_str(&rendered).expect("valid JSON error");
        assert_eq!(parsed["error"]["code"], 3);
        assert_eq!(parsed["error"]["category"], "network_interrupted");
        assert_eq!(parsed["error"]["retryable"], false);
        assert!(
            parsed["error"]["hint"]
                .as_str()
                .unwrap()
                .contains("session logs")
        );
    }

    #[test]
    fn redact_text_masks_known_secrets_and_authorization_headers() {
        let raw = "Authorization: Bearer eyJhbGci.payload.sig and secret=my_pass_42";
        let clean = redact_text(raw, &["my_pass_42"]);
        assert!(!clean.contains("eyJhbGci.payload.sig"));
        assert!(!clean.contains("my_pass_42"));
        assert!(clean.contains("[REDACTED]"));
        let clean = redact_text("Refusing --proxy 0.0.0.0:8787 without bearer token.", &[]);
        assert_eq!(clean, "Refusing --proxy 0.0.0.0:8787 without bearer token.");
    }
}

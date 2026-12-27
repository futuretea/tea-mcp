use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use http::header::{HeaderName, HeaderValue};
use regex::Regex;
use rmcp::model::ProtocolVersion;
use rmcp::service::{
    ClientInitializeError, ClientLifecycleMode, RoleClient, RunningService,
    serve_client_with_lifecycle,
};
use rmcp::transport::TokioChildProcess;
use rmcp::transport::auth::AuthClient;
use rmcp::transport::streamable_http_client::{
    StreamableHttpClientTransport, StreamableHttpClientTransportConfig,
};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::{Mutex, mpsc};

use crate::error::{AppError, redact_text};

use super::{
    McpConnectOptions, McpConnectOutcome, McpNotification, McpTransportTarget, RmcpClient,
    TeaClientHandler,
};

async fn connect_with_auto_fallback<F, T, E, A>(
    mut make_transport: F,
    notify_tx: &mpsc::Sender<McpNotification>,
    timeout: Duration,
    known_secrets: &std::sync::RwLock<Vec<String>>,
    profile_hint: Option<&str>,
) -> Result<RunningService<RoleClient, TeaClientHandler>, AppError>
where
    F: FnMut() -> Result<T, AppError>,
    T: rmcp::transport::IntoTransport<RoleClient, E, A>,
    E: std::error::Error + Send + Sync + 'static,
{
    let lifecycle = ClientLifecycleMode::Auto {
        preferred_versions: vec![ProtocolVersion::V_2026_07_28],
        legacy_version: Some(ProtocolVersion::V_2025_11_25),
    };
    let handler = TeaClientHandler {
        notify_tx: notify_tx.clone(),
        preferred_legacy: None,
    };
    let first = tokio::time::timeout(
        timeout,
        serve_client_with_lifecycle(handler, make_transport()?, lifecycle),
    )
    .await
    .map_err(|_| timeout_err("connect", false))?;
    match first {
        Ok(svc) => Ok(svc),
        Err(e) if should_fallback_to_legacy_init(&e) => {
            let legacy_handler = TeaClientHandler {
                notify_tx: notify_tx.clone(),
                preferred_legacy: Some(ProtocolVersion::V_2025_11_25),
            };
            tokio::time::timeout(
                timeout,
                serve_client_with_lifecycle(
                    legacy_handler,
                    make_transport()?,
                    ClientLifecycleMode::Initialize,
                ),
            )
            .await
            .map_err(|_| timeout_err("connect", false))?
            .map_err(|err| map_init_err(err, known_secrets, profile_hint))
        }
        Err(e) => Err(map_init_err(e, known_secrets, profile_hint)),
    }
}

pub fn register_secret_in_sink(sink: &std::sync::RwLock<Vec<String>>, raw: &str) {
    let mut variants = Vec::new();
    push_secret_variants(&mut variants, raw);
    push_variants_into_sink(sink, variants);
}

fn push_variants_into_sink(sink: &std::sync::RwLock<Vec<String>>, variants: Vec<String>) {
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

fn register_header_secret_in_sink(sink: &std::sync::RwLock<Vec<String>>, name: &str, raw: &str) {
    let mut variants = Vec::new();
    push_header_secret_variants(&mut variants, name, raw);
    push_variants_into_sink(sink, variants);
}

fn register_env_secret_in_sink(sink: &std::sync::RwLock<Vec<String>>, name: &str, raw: &str) {
    let mut variants = Vec::new();
    push_env_secret_variants(&mut variants, name, raw);
    push_variants_into_sink(sink, variants);
}

#[allow(clippy::too_many_arguments)]
async fn connect_http_target(
    url: String,
    headers: HashMap<String, crate::error::RedactedSecret>,
    timeout: Duration,
    insecure: bool,
    auth_manager: Option<rmcp::transport::auth::AuthorizationManager>,
    profile_hint: Option<&str>,
    known_secrets: &std::sync::RwLock<Vec<String>>,
    notify_tx: &mpsc::Sender<McpNotification>,
    warnings: &mut Vec<String>,
) -> Result<RunningService<RoleClient, TeaClientHandler>, AppError> {
    let mut custom_headers = HashMap::new();
    for (k, v) in &headers {
        register_header_secret_in_sink(known_secrets, k, v.expose());
        let name = HeaderName::from_bytes(k.as_bytes())
            .map_err(|e| AppError::usage(format!("Invalid HTTP header name `{k}`: {e}"), None))?;
        let val = HeaderValue::from_str(v.expose()).map_err(|e| {
            AppError::usage(format!("Invalid HTTP header value for `{k}`: {e}"), None)
        })?;
        custom_headers.insert(name, val);
    }

    let mut builder = reqwest::Client::builder().timeout(timeout);
    if insecure {
        warnings.push(
            "WARNING: TLS certificate verification is disabled (`--insecure`). Do not use in production."
                .to_string(),
        );
        builder = builder.danger_accept_invalid_certs(true);
    }
    let http_client = builder.build().map_err(|e| {
        AppError::network(
            "http_client_init",
            format!("Failed to build HTTP client: {e}"),
            false,
            None,
        )
    })?;

    let mut transport_cfg = StreamableHttpClientTransportConfig::with_uri(url);
    transport_cfg.custom_headers = custom_headers;
    transport_cfg.reinit_on_expired_session = false;

    if let Some(mgr) = auth_manager {
        let auth_client = AuthClient::new(http_client, mgr);
        connect_with_auto_fallback(
            || {
                Ok(StreamableHttpClientTransport::with_client(
                    auth_client.clone(),
                    transport_cfg.clone(),
                ))
            },
            notify_tx,
            timeout,
            known_secrets,
            profile_hint,
        )
        .await
    } else {
        connect_with_auto_fallback(
            || {
                Ok(StreamableHttpClientTransport::with_client(
                    http_client.clone(),
                    transport_cfg.clone(),
                ))
            },
            notify_tx,
            timeout,
            known_secrets,
            profile_hint,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn connect_stdio_target(
    command: String,
    args: Vec<String>,
    cwd: Option<String>,
    env: HashMap<String, crate::error::RedactedSecret>,
    timeout: Duration,
    profile_hint: Option<&str>,
    known_secrets: &std::sync::RwLock<Vec<String>>,
    notify_tx: &mpsc::Sender<McpNotification>,
) -> Result<RunningService<RoleClient, TeaClientHandler>, AppError> {
    for (k, v) in &env {
        register_env_secret_in_sink(known_secrets, k, v.expose());
    }
    let tx_stderr = notify_tx.clone();
    connect_with_auto_fallback(
        || {
            let mut cmd = Command::new(&command);
            for var in crate::paths::SENSITIVE_TEA_MCP_ENV_VARS {
                cmd.env_remove(var);
            }
            if let Some(dir) = &cwd {
                cmd.current_dir(dir);
            }
            cmd.args(&args);
            for (k, v) in &env {
                cmd.env(k, v.expose());
            }
            let (proc, stderr_opt) = TokioChildProcess::builder(cmd)
                .stderr(std::process::Stdio::piped())
                .spawn()
                .map_err(|e| {
                    AppError::network(
                        "stdio_spawn",
                        format!("Failed to spawn stdio server `{command}`: {e}"),
                        false,
                        Some("Verify the command is installed and executable.".into()),
                    )
                })?;
            if let Some(stderr) = stderr_opt {
                let tx = tx_stderr.clone();
                tokio::spawn(async move {
                    let mut lines = BufReader::new(stderr).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let _ = tx.try_send(McpNotification::LogMessage {
                            level: "stderr".to_string(),
                            logger: Some("stdio".to_string()),
                            data: Value::String(line),
                        });
                    }
                });
            }
            Ok(proc)
        },
        notify_tx,
        timeout,
        known_secrets,
        profile_hint,
    )
    .await
}

pub async fn connect_rmcp(
    options: McpConnectOptions,
    notify_tx: mpsc::Sender<McpNotification>,
) -> Result<McpConnectOutcome, AppError> {
    let mut warnings = Vec::new();
    let known_secrets = options
        .shared_secrets
        .unwrap_or_else(|| Arc::new(std::sync::RwLock::new(Vec::new())));

    let running = match options.target {
        McpTransportTarget::Http { url, headers } => {
            connect_http_target(
                url,
                headers,
                options.timeout,
                options.insecure,
                options.auth_manager,
                options.profile_hint.as_deref(),
                &known_secrets,
                &notify_tx,
                &mut warnings,
            )
            .await?
        }
        McpTransportTarget::Stdio {
            command,
            args,
            cwd,
            env,
        } => {
            connect_stdio_target(
                command,
                args,
                cwd,
                env,
                options.timeout,
                options.profile_hint.as_deref(),
                &known_secrets,
                &notify_tx,
            )
            .await?
        }
    };

    let peer = running.peer().clone();
    let (protocol_version, server_info_json) = match peer.peer_info() {
        Some(info) => (
            info.protocol_version.clone(),
            serde_json::to_value(info).unwrap_or(Value::Null),
        ),
        None => (ProtocolVersion::V_2025_11_25, Value::Null),
    };

    let client = Arc::new(RmcpClient {
        running: Mutex::new(Some(running)),
        peer,
        protocol_version,
        server_info_json,
        notify_tx,
        active_subscriptions: Mutex::new(HashMap::new()),
        profile_hint: options.profile_hint,
        known_secrets,
        timeout: options.timeout,
    });

    Ok(McpConnectOutcome { client, warnings })
}

fn should_fallback_to_legacy_init(err: &ClientInitializeError) -> bool {
    match err {
        ClientInitializeError::NoCompatibleProtocolVersion {
            server_supported, ..
        } => server_supported
            .iter()
            .any(|v| *v < ProtocolVersion::V_2026_07_28),
        _ => false,
    }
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

pub(crate) fn timeout_err(op: &str, non_idempotent: bool) -> AppError {
    let hint = if non_idempotent {
        "Non-idempotent call timed out and was NOT replayed. Inspect server state before retrying."
    } else {
        "Increase `--timeout` or check server availability with `tea-mcp session ping`."
    };
    AppError::network(
        "timeout",
        format!("MCP `{op}` timed out."),
        false,
        Some(hint.to_string()),
    )
}

fn map_init_err(
    err: ClientInitializeError,
    known_secrets: &std::sync::RwLock<Vec<String>>,
    profile_hint: Option<&str>,
) -> AppError {
    let secrets = known_secrets.read().map(|g| g.clone()).unwrap_or_default();
    map_error_string(&format!("{err}"), &secrets, profile_hint, false)
}

const AUTH_ERROR_MARKERS: &[&str] = &["unauthorized", "forbidden", "authrequired", "auth required"];

fn auth_status_code_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(401|403)\b").expect("valid regex"))
}

const TRANSPORT_ERROR_MARKERS: &[&str] = &[
    "certificate",
    "tls",
    "handshake",
    "connection refused",
    "transport",
    "closed",
    "timeout",
    "dns",
    "broken pipe",
    "reset by peer",
];

pub(crate) fn map_error_string(
    raw: &str,
    secrets: &[String],
    profile_hint: Option<&str>,
    non_idempotent: bool,
) -> AppError {
    let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    let safe = redact_text(raw, &secret_refs);
    let lower = safe.to_lowercase();
    if AUTH_ERROR_MARKERS.iter().any(|m| lower.contains(m))
        || auth_status_code_regex().is_match(&lower)
    {
        let hint = match profile_hint {
            Some(p) => format!(
                "Re-authenticate profile `{p}` with `tea-mcp auth login <server-url> --profile {p}`."
            ),
            None => "Authenticate with `tea-mcp auth login <server-url>` or check `-H` headers."
                .to_string(),
        };
        return AppError::auth(format!("MCP authentication rejected: {safe}"), Some(hint));
    }

    if TRANSPORT_ERROR_MARKERS.iter().any(|m| lower.contains(m)) {
        let hint = if non_idempotent {
            "Connection interrupted during non-idempotent call; request was NOT replayed. Check `tea-mcp session logs`."
        } else if lower.contains("certificate") || lower.contains("tls") {
            "TLS certificate verification failed. Fix server trust or pass `--insecure` only for local dev."
        } else {
            "Check server connectivity or run `tea-mcp session ping`."
        };
        return AppError::network(
            "transport",
            format!("MCP transport error: {safe}"),
            false,
            Some(hint.to_string()),
        );
    }

    AppError::server(format!("MCP server error: {safe}"), None)
}

#[allow(deprecated)]
pub(crate) fn parse_logging_level(level: &str) -> Result<rmcp::model::LoggingLevel, AppError> {
    use rmcp::model::LoggingLevel;
    match level.to_ascii_lowercase().as_str() {
        "debug" => Ok(LoggingLevel::Debug),
        "info" => Ok(LoggingLevel::Info),
        "notice" => Ok(LoggingLevel::Notice),
        "warning" | "warn" => Ok(LoggingLevel::Warning),
        "error" => Ok(LoggingLevel::Error),
        "critical" => Ok(LoggingLevel::Critical),
        "alert" => Ok(LoggingLevel::Alert),
        "emergency" => Ok(LoggingLevel::Emergency),
        other => Err(AppError::usage(
            format!("Unsupported log level `{other}`."),
            Some(
                "Use one of: debug, info, notice, warning, error, critical, alert, emergency."
                    .into(),
            ),
        )),
    }
}

use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use url::Url;

use crate::auth::exec_protocol::{
    ExecCredentialRequest, ExecCredentialResponse, MAX_EXEC_STDERR_BUFFER_BYTES,
    MAX_EXEC_STDERR_LINE_BYTES, MAX_EXEC_STDOUT_BYTES, parse_credential_response,
    sanitize_and_redact_terminal_line, validate_progress_jsonl_line,
};
use crate::auth::is_loopback_host;
use crate::error::{AppError, redact_text};
use crate::paths::SENSITIVE_TEA_MCP_ENV_VARS;
use crate::storage::providers::CredentialProviderRecord;

#[derive(Debug, Clone, Copy)]
pub enum StderrRelayMode {
    /// Suppress diagnostic stderr lines (buffer for error messages only).
    BufferOnly,
    /// Relay sanitized stderr lines directly to CLI stderr (interactive TTY login).
    RelayText,
    /// Validate and relay JSONL progress events to stderr (mediated TUI login).
    RelayProgressJsonl { allow_loopback_http: bool },
}

pub fn allow_loopback_http_for_url(raw_url: &str) -> bool {
    Url::parse(raw_url)
        .ok()
        .and_then(|u| u.host_str().map(is_loopback_host))
        .unwrap_or(false)
}

async fn read_bounded_stdout<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    provider_name: &str,
) -> Result<Vec<u8>, AppError> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader.read(&mut chunk).await.map_err(|e| {
            AppError::auth(
                format!("Failed reading stdout from credential provider `{provider_name}`: {e}"),
                None,
            )
        })?;
        if n == 0 {
            return Ok(buf);
        }
        if buf.len().saturating_add(n) > MAX_EXEC_STDOUT_BYTES {
            return Err(AppError::auth(
                format!(
                    "Credential provider `{provider_name}` stdout exceeded maximum size of {MAX_EXEC_STDOUT_BYTES} bytes."
                ),
                Some(
                    "Ensure the plugin writes only a compact CredentialResponse JSON to stdout."
                        .into(),
                ),
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

async fn drain_stderr<R: tokio::io::AsyncRead + Unpin>(
    reader: R,
    mode: StderrRelayMode,
) -> Result<String, AppError> {
    let mut lines = BufReader::new(reader).lines();
    let mut buffered = String::new();
    while let Ok(Some(raw_line)) = lines.next_line().await {
        // Strip terminal escapes and redact BEFORE truncating so secrets wrapped in ANSI codes
        // or straddling the preview boundary never leak prefixes.
        let safe_line = sanitize_and_redact_terminal_line(&raw_line, MAX_EXEC_STDERR_LINE_BYTES);
        if buffered.len() < MAX_EXEC_STDERR_BUFFER_BYTES {
            if !buffered.is_empty() {
                buffered.push('\n');
            }
            let remaining = MAX_EXEC_STDERR_BUFFER_BYTES.saturating_sub(buffered.len());
            buffered.push_str(&safe_line.chars().take(remaining).collect::<String>());
        }
        match mode {
            StderrRelayMode::BufferOnly => {}
            StderrRelayMode::RelayText => {
                eprintln!("{safe_line}");
            }
            StderrRelayMode::RelayProgressJsonl {
                allow_loopback_http,
            } => {
                if let Some(validated) =
                    validate_progress_jsonl_line(&raw_line, allow_loopback_http)?
                {
                    eprintln!("{validated}");
                }
            }
        }
    }
    Ok(buffered)
}

fn build_provider_command(provider: &CredentialProviderRecord) -> Command {
    let mut cmd = Command::new(&provider.command);
    cmd.args(&provider.args);
    for var in SENSITIVE_TEA_MCP_ENV_VARS {
        cmd.env_remove(var);
    }
    for (k, v) in &provider.env {
        if SENSITIVE_TEA_MCP_ENV_VARS
            .iter()
            .any(|blocked| blocked.eq_ignore_ascii_case(k))
        {
            continue;
        }
        cmd.env(k, v);
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    cmd
}

async fn wait_for_child(
    child: &mut tokio::process::Child,
    provider_name: &str,
) -> Result<std::process::ExitStatus, AppError> {
    child.wait().await.map_err(|e| {
        AppError::auth(
            format!("Failed waiting for credential provider `{provider_name}`: {e}"),
            None,
        )
    })
}

async fn communicate_with_child(
    mut child: tokio::process::Child,
    provider_name: &str,
    payload: &[u8],
    stderr_mode: StderrRelayMode,
) -> Result<(Vec<u8>, String, std::process::ExitStatus), AppError> {
    let mut stdin = child.stdin.take().ok_or_else(|| {
        AppError::server(
            format!("Failed to attach stdin for credential provider `{provider_name}`."),
            None,
        )
    })?;
    let stdout = child.stdout.take().ok_or_else(|| {
        AppError::server(
            format!("Failed to attach stdout for credential provider `{provider_name}`."),
            None,
        )
    })?;
    let stderr = child.stderr.take().ok_or_else(|| {
        AppError::server(
            format!("Failed to attach stderr for credential provider `{provider_name}`."),
            None,
        )
    })?;

    let _ = stdin.write_all(payload).await;
    let _ = stdin.shutdown().await;
    drop(stdin);

    let result = tokio::try_join!(
        read_bounded_stdout(stdout, provider_name),
        drain_stderr(stderr, stderr_mode),
        wait_for_child(&mut child, provider_name)
    );
    match result {
        Ok(tuple) => Ok(tuple),
        Err(err) => {
            // Immediately terminate and reap child on stdout overflow or rejected progress JSONL.
            let _ = child.kill().await;
            Err(err)
        }
    }
}

fn interpret_exec_output(
    provider_name: &str,
    stdout_bytes: &[u8],
    stderr_buf: &str,
    exit_status: std::process::ExitStatus,
) -> Result<ExecCredentialResponse, AppError> {
    // Even on non-zero exit, prefer a structured v1 CredentialResponse if stdout contains one.
    if !stdout_bytes.is_empty()
        && let Ok(parsed) = parse_credential_response(provider_name, stdout_bytes)
    {
        return Ok(parsed);
    }

    if !exit_status.success() {
        let code_desc = exit_status
            .code()
            .map(|c| format!("exit code {c}"))
            .unwrap_or_else(|| "terminated by signal".to_string());
        let detail = stderr_buf.trim();
        let msg = if detail.is_empty() {
            format!("Credential provider `{provider_name}` failed ({code_desc}).")
        } else {
            format!(
                "Credential provider `{provider_name}` failed ({code_desc}): {}",
                redact_text(detail, &[])
            )
        };
        return Err(AppError::auth(msg, None));
    }

    parse_credential_response(provider_name, stdout_bytes)
}

pub async fn invoke_exec_provider(
    provider: &CredentialProviderRecord,
    request: &ExecCredentialRequest,
    timeout: Duration,
    stderr_mode: StderrRelayMode,
) -> Result<ExecCredentialResponse, AppError> {
    let payload = serde_json::to_vec(request).map_err(|e| {
        AppError::server(
            format!(
                "Failed to serialize request for credential provider `{}`: {e}",
                provider.name
            ),
            None,
        )
    })?;

    let mut cmd = build_provider_command(provider);
    let child = cmd.spawn().map_err(|e| {
        AppError::auth(
            format!(
                "Failed to spawn credential provider `{}` (`{}`): {e}",
                provider.name, provider.command
            ),
            Some(format!(
                "Verify `{}` is installed and executable, or update it with `tea-mcp auth provider add {} --command <path>`.",
                provider.command, provider.name
            )),
        )
    })?;

    let (stdout_bytes, stderr_buf, exit_status) = tokio::time::timeout(
        timeout,
        communicate_with_child(child, &provider.name, &payload, stderr_mode),
    )
    .await
    .map_err(|_| {
        AppError::network(
            "timeout",
            format!(
                "Credential provider `{}` timed out after {}s.",
                provider.name,
                timeout.as_secs()
            ),
            false,
            Some("Retry or increase provider timeout with `tea-mcp auth provider add`.".into()),
        )
    })??;

    interpret_exec_output(&provider.name, &stdout_bytes, &stderr_buf, exit_status)
}
